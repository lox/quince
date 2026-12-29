package reviews

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
)

// Reporter belongs to one trunk tracking period. A fresh generation prevents
// reconnecting a bot from reviving an old production baseline.
type Reporter struct {
	BotID                        int64
	Login, Generation, TokenHash string
}

func (s *Service) tracking(a App) bool {
	return a.RepositoryID == s.productionRepo && s.productionRepo > 0 || a.reporter.Generation != ""
}

func (s *Service) botID(a App) int64 {
	if a.RepositoryID == s.productionRepo {
		return s.deployerID
	}
	return a.reporter.BotID
}

// DeploymentBots lists candidates, never inferring trust from a deployment.
func (s *Service) DeploymentBots(ctx context.Context, repo string, id int64) (map[int64]string, error) {
	s.mu.Lock()
	a, err := s.releaseApp(id)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	gh, err := s.github.repositorySession(ctx, a, repo, map[string]string{"deployments": "read"})
	if err != nil {
		return nil, errors.New("check that the Quince GitHub App has read access to deployments")
	}
	var identity struct{ ID int64 }
	if err := gh.request(ctx, "GET", "", nil, &identity); err != nil || identity.ID != id {
		return nil, errors.New("could not confirm the GitHub repository identity")
	}
	var deployments []struct {
		Environment string
		Creator     struct {
			ID          int64
			Login, Type string
		}
	}
	if err := gh.request(ctx, "GET", "/deployments?environment=production&per_page=100", nil, &deployments); err != nil {
		return nil, errors.New("could not list production deployments on GitHub")
	}
	bots := map[int64]string{}
	for _, d := range deployments {
		b := d.Creator
		if d.Environment == "production" && b.Type == "Bot" && b.ID > 0 && b.Login != "" && b.Login != "github-actions[bot]" {
			bots[b.ID] = b.Login
		}
	}
	return bots, nil
}

// SetReporter returns a new CI secret once. It never accepts a caller-supplied secret.
func (s *Service) SetReporter(ctx context.Context, repo string, id int64, revision, choice string) (string, error) {
	var reporter Reporter
	switch choice {
	case "off":
	case "ci":
		reporter.Generation = rand.Text()
	default:
		bot, err := strconv.ParseInt(choice, 10, 64)
		if err != nil || bot <= 0 {
			return "", errors.New("choose a deployment reporter")
		}
		bots, err := s.DeploymentBots(ctx, repo, id)
		if err != nil {
			return "", err
		}
		if bots[bot] == "" {
			return "", errors.New("choose a detected production bot")
		}
		reporter = Reporter{BotID: bot, Login: bots[bot], Generation: rand.Text()}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.releaseApp(id)
	if err != nil || !a.allows(repo) || id == s.productionRepo || revision != s.revision() {
		return "", errors.New("deployment settings unavailable or changed; reload and try again")
	}
	if choice != "off" && s.tracking(a) {
		return "", errors.New("stop tracking before changing reporters")
	}
	var token string
	if choice == "ci" {
		token = fmt.Sprintf("qdeploy_%d.%s%s", a.InstallationID, rand.Text(), rand.Text())
		reporter.TokenHash = hash(token)
	}
	next := s.config
	next.Integrations = maps.Clone(next.Integrations)
	in := next.Integrations[a.ID]
	in.Installations = slices.Clone(in.Installations)
	for n := range in.Installations {
		i := &in.Installations[n]
		if i.ID != a.InstallationID {
			continue
		}
		i.Repositories = slices.Clone(i.Repositories)
		for k, r := range i.Repositories {
			if r.ID == id && r.Name == repo {
				i.Repositories[k].Reporter = reporter
				next.Integrations[a.ID] = in
				if err := s.saveConfiguration(ctx, next); err != nil {
					return "", errors.New("could not save deployment settings")
				}
				return token, nil
			}
		}
	}
	return "", errors.New("repository not found")
}

// ReportFromCI authenticates and records under the same lock as revocation.
func (s *Service) ReportFromCI(ctx context.Context, d Deployment, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.releaseApp(d.RepositoryID)
	if err != nil || a.RepositoryID == s.productionRepo || subtle.ConstantTimeCompare([]byte(hash(token)), []byte(a.reporter.TokenHash)) != 1 {
		return errors.New("invalid deployment token")
	}
	return s.recordDeployment(ctx, a, d, 0)
}

// DeploymentStatus also identifies reporters managed by server configuration.
func (s *Service) DeploymentStatus(ctx context.Context, id int64) (Deployment, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.releaseApp(id)
	if err != nil || !s.tracking(a) {
		return Deployment{}, false, err
	}
	d, err := s.production(ctx, a)
	return d, id == s.productionRepo, err
}
