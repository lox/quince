package reviews

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// GitHub speaks only GitHub's App REST API. BaseURL is overridden by local tests.
type GitHub struct {
	Client  *http.Client
	BaseURL string
}

var errGitHubRejected = errors.New("GitHub rejected request")
var errGitHubUnavailable = errors.New("GitHub unavailable")
var errPatchExpired = errors.New("deadline expired before GitHub PATCH dispatch")

type githubSession struct {
	api         *GitHub
	token, repo string
	app         App
	issued      time.Time
	mu          sync.Mutex
}

func privateKey(raw string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(strings.ReplaceAll(raw, `\n`, "\n")))
	if block == nil {
		return nil, errors.New("supply a PEM RSA GitHub App private key")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		value, e := x509.ParsePKCS8PrivateKey(block.Bytes)
		if e == nil {
			key, _ = value.(*rsa.PrivateKey)
		}
	}
	if key == nil || key.N.BitLen() < 2048 {
		return nil, errors.New("GitHub App key must be RSA with at least 2048 bits")
	}
	return key, nil
}

func appJWT(a App) (string, error) {
	key, err := privateKey(a.PrivateKey)
	if err != nil {
		return "", err
	}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims, _ := json.Marshal(map[string]any{"iat": time.Now().Add(-time.Minute).Unix(), "exp": time.Now().Add(9 * time.Minute).Unix(), "iss": strconv.FormatInt(a.AppID, 10)})
	unsigned := header + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(unsigned))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (g *GitHub) request(ctx context.Context, token, method, path string, input, output any) error {
	base := g.BaseURL
	if base == "" {
		base = "https://api.github.com"
	}
	var body []byte
	if input != nil {
		var err error
		body, err = json.Marshal(input)
		if err != nil {
			return err
		}
	}
	client := http.Client{Timeout: 30 * time.Second}
	if g.Client != nil {
		client = *g.Client
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for attempt := 0; attempt < 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
		if err != nil {
			return errors.New("invalid GitHub request")
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		req.Header.Set("Content-Type", "application/json")
		if method == "PATCH" && ctx.Err() == context.DeadlineExceeded {
			return errPatchExpired
		}
		var connected atomic.Bool
		transport := client.Transport
		if transport == nil {
			transport = http.DefaultTransport
		}
		baseTransport, standard := transport.(*http.Transport)
		tracePatch := method == "PATCH" && standard
		if tracePatch {
			// Give each check update one fresh connection. A stale socket or
			// HTTP/2 stream reset can otherwise trigger a hidden second attempt.
			patch := baseTransport.Clone()
			patch.Protocols = new(http.Protocols)
			patch.Protocols.SetHTTP1(true)
			if patch.TLSClientConfig != nil {
				// Clone can inherit h2 negotiation from an earlier GET.
				patch.TLSClientConfig.NextProtos = []string{"http/1.1"}
			}
			patch.DisableKeepAlives = true
			client.Transport = patch
			trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected.Store(true) }}
			req = req.WithContext(httptrace.WithClientTrace(ctx, trace))
		}
		res, err := client.Do(req)
		if err != nil {
			// Only the standard transport guarantees GotConn before dispatch.
			// Once connected, a timeout may conceal a successful GitHub write.
			if tracePatch && !connected.Load() && ctx.Err() == context.DeadlineExceeded {
				return errPatchExpired
			}
			if method == "GET" && attempt < 2 && sleep(ctx, time.Duration(attempt+1)*time.Second) == nil {
				continue
			}
			return fmt.Errorf("%w: request outcome unknown", errGitHubUnavailable)
		}
		raw, readErr := io.ReadAll(io.LimitReader(res.Body, (8<<20)+1))
		res.Body.Close()
		if method == "GET" && (res.StatusCode == 429 || res.StatusCode >= 500) && attempt < 2 {
			if err := sleep(ctx, time.Duration(attempt+1)*time.Second); err != nil {
				return err
			}
			continue
		}
		if readErr != nil {
			return fmt.Errorf("%w: incomplete response", errGitHubUnavailable)
		}
		if len(raw) > 8<<20 {
			return errors.New("GitHub response too large")
		}
		if res.StatusCode < 200 || res.StatusCode >= 300 {
			// Authentication/validation/rate-limit rejections are definite. A
			// timeout or server/proxy error can follow a successful write.
			if res.StatusCode >= 400 && res.StatusCode < 500 && res.StatusCode != 408 {
				return fmt.Errorf("%w: HTTP %d", errGitHubRejected, res.StatusCode)
			}
			if res.StatusCode == 408 || res.StatusCode >= 500 {
				return fmt.Errorf("%w: HTTP %d", errGitHubUnavailable, res.StatusCode)
			}
			return fmt.Errorf("GitHub returned HTTP %d", res.StatusCode)
		}
		if output != nil && json.Unmarshal(raw, output) != nil {
			return errors.New("invalid GitHub response")
		}
		return nil
	}
	return errors.New("GitHub read retries exhausted")
}

type githubInstallation struct {
	ID      int64
	AppID   int64 `json:"app_id"`
	Account struct {
		Login string
		ID    int64
	}
	SuspendedAt *string `json:"suspended_at"`
}

func (g *GitHub) verifyInstallation(ctx context.Context, a App) (int64, error) {
	jwt, err := appJWT(a)
	if err != nil {
		return 0, err
	}
	installationPath := fmt.Sprintf("/app/installations/%d", a.InstallationID)
	var installation githubInstallation
	if err := g.request(ctx, jwt, "GET", installationPath, nil, &installation); err != nil {
		return 0, err
	}
	if installation.ID != a.InstallationID || installation.AppID != a.AppID || installation.Account.ID <= 0 || a.GitHubOwnerID != 0 && installation.Account.ID != a.GitHubOwnerID || !strings.EqualFold(installation.Account.Login, a.Owner) || installation.SuspendedAt != nil {
		return 0, errors.New("GitHub installation does not match approved App owner")
	}
	return installation.Account.ID, nil
}

// verifyRepository pins the GitHub identity behind a name. A key rotation
// must still reach the same repository the owner originally approved.
func (g *GitHub) verifyRepository(ctx context.Context, a App, r Repository) (int64, error) {
	a.Projects = map[string]string{r.Name: r.Project}
	gh, err := g.session(ctx, a, r.Name)
	if err != nil {
		return 0, fmt.Errorf("verify repository %s: %w", r.Name, err)
	}
	var repo struct {
		ID       int64
		FullName string `json:"full_name"`
	}
	if err := gh.request(ctx, "GET", "", nil, &repo); err != nil {
		return 0, fmt.Errorf("verify repository %s: %w", r.Name, err)
	}
	if repo.ID <= 0 || !strings.EqualFold(repo.FullName, r.Name) || r.ID != 0 && repo.ID != r.ID {
		return 0, errors.New("repository identity changed; remove and explicitly approve it again")
	}
	return repo.ID, nil
}

type InstallationRepository struct {
	Name   string
	Public bool
}

// installationRepositories lists the repositories an installation can see, for
// the configuration picker. The token is limited to metadata and is never used
// for reviews; listed repositories are still verified and approved on save.
func (g *GitHub) installationRepositories(ctx context.Context, a App) ([]InstallationRepository, error) {
	if _, err := g.verifyInstallation(ctx, a); err != nil {
		return nil, err
	}
	jwt, err := appJWT(a)
	if err != nil {
		return nil, err
	}
	var token struct{ Token string }
	if err := g.request(ctx, jwt, "POST", fmt.Sprintf("/app/installations/%d/access_tokens", a.InstallationID), map[string]any{"permissions": map[string]string{"metadata": "read"}}, &token); err != nil {
		return nil, err
	}
	if token.Token == "" {
		return nil, errors.New("GitHub issued no installation token")
	}
	var repos []InstallationRepository
	for page := 1; page <= 10; page++ {
		var batch struct {
			Repositories []struct {
				FullName   string `json:"full_name"`
				Visibility string
				Private    *bool
				Archived   bool
			}
		}
		if err := g.request(ctx, token.Token, "GET", fmt.Sprintf("/installation/repositories?per_page=100&page=%d", page), nil, &batch); err != nil {
			return nil, err
		}
		for _, r := range batch.Repositories {
			name := strings.ToLower(r.FullName)
			if !r.Archived && validRepository(name) && strings.HasPrefix(name, a.Owner+"/") {
				public := r.Visibility == "public" || r.Visibility == "" && r.Private != nil && !*r.Private
				repos = append(repos, InstallationRepository{Name: name, Public: public})
			}
		}
		if len(batch.Repositories) < 100 {
			break
		}
	}
	return repos, nil
}

func (g *GitHub) session(ctx context.Context, a App, repo string) (*githubSession, error) {
	return g.repositorySession(ctx, a, repo, map[string]string{"checks": "write", "contents": "read", "pull_requests": "read"})
}

func (g *GitHub) repositorySession(ctx context.Context, a App, repo string, permissions map[string]string) (*githubSession, error) {
	if !a.allows(repo) {
		return nil, errors.New("repository not approved")
	}
	if _, err := g.verifyInstallation(ctx, a); err != nil {
		return nil, err
	}
	jwt, err := appJWT(a)
	if err != nil {
		return nil, err
	}
	installationPath := fmt.Sprintf("/app/installations/%d", a.InstallationID)
	_, name, _ := strings.Cut(repo, "/")
	var token struct{ Token string }
	// Restrict the installation token to this one approved repository.
	err = g.request(ctx, jwt, "POST", installationPath+"/access_tokens", map[string]any{"repositories": []string{name}, "permissions": permissions}, &token)
	if err != nil {
		return nil, err
	}
	if token.Token == "" {
		return nil, errors.New("GitHub issued no installation token")
	}
	return &githubSession{api: g, token: token.Token, repo: repo, app: a, issued: time.Now()}, nil
}

func (g *githubSession) request(ctx context.Context, method, suffix string, input, output any) error {
	g.mu.Lock()
	if time.Since(g.issued) > 50*time.Minute {
		fresh, err := g.api.session(ctx, g.app, g.repo)
		if err != nil {
			g.mu.Unlock()
			return err
		}
		g.token, g.issued = fresh.token, fresh.issued
	}
	token := g.token
	g.mu.Unlock()
	return g.api.request(ctx, token, method, "/repos/"+g.repo+suffix, input, output)
}

func (g *githubSession) current(ctx context.Context, j Job) (bool, error) {
	if j.Kind != "" {
		return g.currentPush(ctx, j)
	}
	_, current, err := g.currentPull(ctx, j)
	return current, err
}

func (g *githubSession) currentPull(ctx context.Context, j Job) (pull, bool, error) {
	var p pull
	if err := g.request(ctx, "GET", fmt.Sprintf("/pulls/%d", j.Number), nil, &p); err != nil {
		return p, false, err
	}
	return p, p.State == "open" && !p.Draft && p.Head.SHA == j.HeadSHA && p.Base.Ref == j.Context.BaseRef && p.Base.Repo.ID == j.RepositoryID && strings.EqualFold(p.Base.Repo.FullName, j.Repository), nil
}

func (g *githubSession) createCheck(ctx context.Context, j Job) (int64, error) {
	var check struct{ ID int64 }
	body := map[string]any{"name": "Quince", "head_sha": j.HeadSHA, "status": "in_progress", "external_id": j.ID, "started_at": time.Now().UTC().Format(time.RFC3339)}
	if j.Kind != "" {
		body["name"] = "Quince / " + j.Kind
	}
	err := g.request(ctx, "POST", "/check-runs", body, &check)
	if err == nil && check.ID <= 0 {
		err = errors.New("GitHub returned no check ID")
	}
	return check.ID, err
}

func (g *githubSession) changed(ctx context.Context, j *Job) (map[string]map[int]bool, error) {
	var comparison struct {
		MergeBase struct{ SHA string } `json:"merge_base_commit"`
		Files     []struct {
			Filename, Patch string
			Previous        string `json:"previous_filename"`
		}
	}
	// Unlike pulls/files this is frozen to the stored base/head pair, even if
	// the PR base moves between the state check and annotation publication.
	err := g.request(ctx, "GET", "/compare/"+j.BaseSHA+"..."+j.HeadSHA+"?per_page=1", nil, &comparison)
	if err != nil {
		return nil, err
	}
	if len(comparison.Files) >= 300 {
		return nil, errors.New("comparison reaches GitHub's 300-file limit; review cannot safely annotate it")
	}
	if j.Kind != "" && comparison.MergeBase.SHA != j.BaseSHA {
		return nil, errors.New("push is not a fast-forward; review coverage interrupted")
	}
	if j.Project == Projectless || j.ContentOnly {
		if !shaPattern.MatchString(comparison.MergeBase.SHA) || j.MergeBase != "" && j.MergeBase != comparison.MergeBase.SHA {
			return nil, errors.New("GitHub did not confirm the review merge base")
		}
		j.MergeBase = comparison.MergeBase.SHA
	}
	lines := map[string]map[int]bool{}
	var areas []string
	for _, file := range comparison.Files {
		lines[file.Filename] = ChangedLines(file.Patch)
		if j.Contributor != nil && j.ShadowRisk == nil {
			for _, name := range []string{file.Filename, file.Previous} {
				areas = append(areas, riskAreas(name)...)
			}
		}
	}
	if j.Contributor != nil && j.ShadowRisk == nil {
		slices.Sort(areas)
		level := "normal"
		if len(areas) > 0 {
			level = "elevated"
		}
		j.ShadowRisk = &ShadowRisk{Level: level, Areas: slices.Compact(areas), WouldEscalate: j.Contributor.External && len(areas) > 0}
	}
	return lines, nil
}

// Use path components rather than substring matches (e.g. author.go is not auth).
func riskAreas(name string) []string {
	name = strings.ToLower(name)
	var areas []string
	switch path.Base(name) {
	case "go.mod", "go.sum", "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "cargo.toml", "cargo.lock", "requirements.txt", "pyproject.toml", "poetry.lock", "uv.lock", "gemfile", "gemfile.lock":
		areas = append(areas, "dependencies")
	case "dockerfile", "makefile", "jenkinsfile", ".gitlab-ci.yml", "action.yml", "action.yaml":
		areas = append(areas, "build")
	case "codeowners":
		areas = append(areas, "ownership")
	}
	if strings.HasPrefix(name, ".github/workflows/") || strings.HasPrefix(name, ".github/actions/") || strings.HasPrefix(name, ".buildkite/") || strings.HasPrefix(name, ".circleci/") {
		areas = append(areas, "ci")
	}
	for part := range strings.SplitSeq(name, "/") {
		stem, _, _ := strings.Cut(part, ".")
		switch stem {
		case "auth", "authentication", "authorization", "authz", "oauth", "permissions", "secrets", "credentials":
			areas = append(areas, "access")
		case "deploy", "deployment", "release", "publish":
			areas = append(areas, "release")
		case "migrations", "migration":
			areas = append(areas, "migrations")
		}
	}
	return areas
}

func (g *githubSession) finish(ctx context.Context, j Job, conclusion, message string) error {
	output := map[string]any{"title": "Review " + conclusion, "summary": message}
	if j.Result != nil && (conclusion == "success" || conclusion == "neutral" || conclusion == "failure") {
		annotations := []map[string]any{}
		blocking := 0
		for _, f := range j.Result.Findings {
			level := "notice"
			if f.Severity == "medium" {
				level = "warning"
			}
			if severityRank(f.Severity) >= 2 {
				level = "failure"
			}
			if severityRank(f.Severity) >= severityRank(j.FailOn) {
				blocking++
			}
			annotations = append(annotations, map[string]any{"path": f.Path, "start_line": f.StartLine, "end_line": f.EndLine, "annotation_level": level, "title": f.Title, "message": f.Message + "\n\nSuggested fix: " + f.Suggestion})
		}
		output = map[string]any{"title": fmt.Sprintf("%d blocking, %d advisory issues", blocking, len(annotations)-blocking), "summary": j.Result.Summary, "annotations": annotations}
	}
	if j.LocalThread != "" {
		output["summary"] = fmt.Sprintf("Trusted local Amp review (%s). Both Git trees match. No hosted review ran.\n\n%s", j.ReusedFrom, output["summary"])
	} else if j.ReusedFrom != "" {
		output["summary"] = fmt.Sprintf("Identical snapshots reviewed by Quince (%s). No new Amp run.\n\n%s", j.ReusedFrom, output["summary"])
	}
	if j.Event == "reconcile.trunk" {
		output["summary"] = fmt.Sprintf("Recovered aggregate %.8s..%.8s.\n\n%s", j.BaseSHA, j.HeadSHA, output["summary"])
	}
	body := map[string]any{"status": "completed", "conclusion": conclusion, "completed_at": time.Now().UTC().Format(time.RFC3339), "output": output}
	// Link the latest first-reviewer thread; the summary credits the second.
	for i := len(j.Threads) - 1; i >= 0; i-- {
		if j.Escalation == nil || !slices.Contains(j.Escalation.Threads, j.Threads[i].ID) {
			body["details_url"] = "https://ampcode.com/threads/" + j.Threads[i].ID
			break
		}
	}
	return g.request(ctx, "PATCH", fmt.Sprintf("/check-runs/%d", j.CheckID), body, nil)
}

// accept passes the check without resending annotations: GitHub appends
// them on every update, and the published findings stay on the lines.
func (g *githubSession) accept(ctx context.Context, j Job, a *Acceptance) error {
	blocking := 0
	for _, f := range j.Result.Findings {
		if severityRank(f.Severity) >= severityRank(j.FailOn) {
			blocking++
		}
	}
	output := map[string]any{
		"title":   fmt.Sprintf("Accepted by %s: %d blocking, %d advisory issues", a.By, blocking, len(j.Result.Findings)-blocking),
		"summary": fmt.Sprintf("%s accepted the blocking findings: %s\n\n%s", a.By, a.Reason, j.Result.Summary),
	}
	return g.request(ctx, "PATCH", fmt.Sprintf("/check-runs/%d", j.CheckID), map[string]any{"conclusion": "neutral", "output": output}, nil)
}

type checkRun struct {
	ID                 int64
	Name               string
	ExternalID         string `json:"external_id"`
	HeadSHA            string `json:"head_sha"`
	Status, Conclusion string
	App                struct{ ID int64 }
}

func (c checkRun) matches(appID int64, j Job) bool {
	return c.App.ID == appID && c.ExternalID == j.ID && c.HeadSHA == j.HeadSHA
}

func (g *githubSession) checkPage(ctx context.Context, path string, page int) ([]checkRun, error) {
	var response struct {
		Checks []checkRun `json:"check_runs"`
	}
	err := g.request(ctx, "GET", fmt.Sprintf("%s/check-runs?filter=all&per_page=100&page=%d", path, page), nil, &response)
	return response.Checks, err
}

// findCheck resolves a lost creation response. An inconclusive search leaves
// the job unknown rather than creating a second check.
func (g *githubSession) findCheck(ctx context.Context, j Job) int64 {
	for page := 1; page <= 10; page++ {
		checks, err := g.checkPage(ctx, "/commits/"+j.HeadSHA, page)
		if err != nil {
			return 0
		}
		for _, check := range checks {
			if check.matches(g.app.AppID, j) {
				if check.ID == 0 {
					break
				}
				return check.ID
			}
		}
		if len(checks) < 100 {
			break
		}
	}
	return 0
}

// check reads a review's GitHub check and confirms it is the one this
// review created, so owner actions never change another check.
func (g *githubSession) check(ctx context.Context, j Job) (checkRun, error) {
	var check checkRun
	if err := g.request(ctx, "GET", fmt.Sprintf("/check-runs/%d", j.CheckID), nil, &check); err != nil {
		return check, err
	}
	if check.ID != j.CheckID || !check.matches(g.app.AppID, j) {
		return check, errors.New("check does not belong to this review")
	}
	return check, nil
}

func (g *githubSession) link(ctx context.Context, checkID int64, id string) error {
	return g.request(ctx, "PATCH", fmt.Sprintf("/check-runs/%d", checkID), map[string]any{"details_url": "https://ampcode.com/threads/" + id}, nil)
}

func (g *githubSession) openPulls(ctx context.Context) ([]pull, error) {
	var pulls []pull
	for page := 1; page <= 10; page++ {
		var batch []pull
		if err := g.request(ctx, "GET", fmt.Sprintf("/pulls?state=open&sort=updated&direction=desc&per_page=100&page=%d", page), nil, &batch); err != nil {
			return nil, err
		}
		pulls = append(pulls, batch...)
		if len(batch) < 100 {
			break
		}
	}
	return pulls, nil
}
