package reviews

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"ampcode.com/lox/quince/internal/store"
)

type pull struct {
	Association string                 `json:"author_association"`
	User        struct{ Login string } `json:"user"`
	Number      int                    `json:"number"`
	State       string                 `json:"state"`
	Draft       bool                   `json:"draft"`
	Title       string                 `json:"title"`
	Body        string                 `json:"body"`
	UpdatedAt   string                 `json:"updated_at"`
	Base        struct {
		SHA, Ref string
		Repo     struct {
			ID       int64
			FullName string `json:"full_name"`
		}
	} `json:"base"`
	Head struct {
		SHA, Ref string
		Repo     struct{ ID int64 }
	} `json:"head"`
}

// A trusted author need not control subsequent pushes to a fork.
func (p pull) trusted() bool {
	return p.User.Login != "" && p.Head.Repo.ID == p.Base.Repo.ID &&
		(p.Association == "OWNER" || p.Association == "MEMBER" || p.Association == "COLLABORATOR")
}

func (p pull) job(repo string, id int64) Job {
	return Job{Repository: strings.ToLower(repo), RepositoryID: id, Number: p.Number, BaseSHA: p.Base.SHA, HeadSHA: p.Head.SHA, Context: Context{p.Title, p.Body, p.Base.Ref, p.Head.Ref}}
}

// Webhook authenticates one App, then separately authorizes installation and
// repository before recording anything. A signature alone never grants execution.
func (s *Service) Webhook(w http.ResponseWriter, r *http.Request) {
	s.SharedWebhook(w, r, nil)
}

// SharedWebhook selects a ledger only after authenticating the shared App.
func (s *Service) SharedWebhook(w http.ResponseWriter, r *http.Request, owner func(int64) *Service) {
	if r.PathValue("owner") != s.Route() {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "invalid webhook body", http.StatusRequestEntityTooLarge)
		return
	}
	s.mu.Lock()
	in, ok := s.config.Integrations[r.PathValue("app")]
	s.mu.Unlock()
	mac := hmac.New(sha256.New, []byte(in.WebhookSecret))
	mac.Write(body)
	signature, err := hex.DecodeString(strings.TrimPrefix(r.Header.Get("X-Hub-Signature-256"), "sha256="))
	if !ok || err != nil || !strings.HasPrefix(r.Header.Get("X-Hub-Signature-256"), "sha256=") || !hmac.Equal(signature, mac.Sum(nil)) {
		http.Error(w, "invalid webhook signature", http.StatusUnauthorized)
		return
	}
	delivery := r.Header.Get("X-GitHub-Delivery")
	if delivery == "" || len(delivery) > 200 {
		http.Error(w, "invalid delivery ID", 400)
		return
	}
	var event struct {
		Ref, Before, After       string
		HeadCommit               struct{ ID, Message string } `json:"head_commit"`
		Forced, Created, Deleted bool
		Action                   string                     `json:"action"`
		Changes                  map[string]json.RawMessage `json:"changes"`
		Number                   int                        `json:"number"`
		Installation             struct{ ID int64 }         `json:"installation"`
		Repository               struct {
			ID       int64
			FullName string `json:"full_name"`
		} `json:"repository"`
		Pull       pull `json:"pull_request"`
		Deployment struct {
			ID               int64
			Environment, SHA string
			Creator          struct{ ID int64 }
		} `json:"deployment"`
		Status struct {
			ID                 int64
			State, Environment string
			Creator            struct{ ID int64 }
		} `json:"deployment_status"`
		Check struct {
			ID         int64
			HeadSHA    string `json:"head_sha"`
			ExternalID string `json:"external_id"`
			App        struct{ ID int64 }
		} `json:"check_run"`
		Requested struct{ Identifier string } `json:"requested_action"`
		Suite     struct {
			ID  int64
			App struct{ ID int64 }
		} `json:"check_suite"`
	}
	if json.Unmarshal(body, &event) != nil {
		http.Error(w, "invalid webhook JSON", 400)
		return
	}
	if r.Header.Get("X-GitHub-Event") == "ping" {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if owner != nil {
		s = owner(event.Installation.ID)
		if s == nil {
			http.Error(w, "installation not connected", 403)
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deleted {
		http.Error(w, "installation not connected", 403)
		return
	}
	for _, app := range s.config.Integrations {
		if app.AppID == in.AppID {
			in = app
			break
		}
	}
	a, approved := s.config.resolve(in.ID, event.Installation.ID, event.Repository.FullName)
	if !approved || !a.Enabled || a.RepositoryID != event.Repository.ID || event.Repository.ID <= 0 {
		if !approved && r.Header.Get("X-GitHub-Event") == "pull_request" {
			// Surface it for one-click approval; still reject it and create no job.
			// A failed write must be visible in GitHub's delivery log.
			if err := s.notePending(r.Context(), in, event.Installation.ID, event.Repository.FullName, event.Repository.ID, event.Number, event.Pull.Title); err != nil {
				http.Error(w, "repository not approved; recording it for approval failed", http.StatusServiceUnavailable)
				return
			}
		}
		http.Error(w, "repository or installation not approved", 403)
		return
	}
	switch r.Header.Get("X-GitHub-Event") {
	case "deployment_status":
		d, status := event.Deployment, event.Status
		bot := s.botID(a)
		if !a.Trunk || bot == 0 || event.Action != "created" || status.State != "success" || d.Environment != "production" || status.Environment != "production" || d.Creator.ID != bot || status.Creator.ID != bot {
			break
		}
		err = s.recordDeployment(r.Context(), a, Deployment{RepositoryID: a.RepositoryID, Sequence: status.ID, SHA: d.SHA}, d.ID)
	case "push":
		if !a.Trunk || event.Ref != "refs/heads/"+a.TrunkRef {
			break
		}
		if event.Forced || event.Created || event.Deleted {
			err = s.markGap(r.Context(), a, strings.ToLower(event.Repository.FullName), event.After, delivery)
			break
		}
		j := pushJob(a, strings.ToLower(event.Repository.FullName), "trunk", event.Before, event.After, a.TrunkRef)
		if !validJob(j) || event.Before == event.After {
			http.Error(w, "invalid push", 400)
			return
		}
		j.Event, j.Delivery = "push", delivery
		if title, _, _ := strings.Cut(event.HeadCommit.Message, "\n"); event.HeadCommit.ID == event.After && len(title) <= 1024 && strings.TrimSpace(title) != "" {
			j.Context.Title = strings.TrimSpace(title)
		}
		err = s.enqueue(r.Context(), a, j)
	case "pull_request":
		if a.SkipPR {
			break
		}
		event.Pull.Number = event.Number
		j := event.Pull.job(event.Repository.FullName, event.Repository.ID)
		if !validJob(j) {
			http.Error(w, "invalid pull request", 400)
			return
		}
		// Some deliveries omit changes. In that case compare the frozen
		// target in the ledger rather than ignoring a possible retarget.
		if event.Action == "edited" && event.Changes != nil && event.Changes["base"] == nil {
			break
		}
		if slices.Contains([]string{"opened", "reopened", "synchronize", "ready_for_review", "edited"}, event.Action) && !event.Pull.Draft && event.Pull.State == "open" {
			j.Event, j.Delivery = "pull_request."+event.Action, delivery
			err = s.enqueue(r.Context(), a, j)
		}
		// Closed/draft/superseded work is cancelled by the worker's live
		// state check (also while running). Delayed webhooks must not cancel
		// a subsequently reopened PR or a newer head based on arrival order.
	case "check_run":
		if event.Check.App.ID != a.AppID {
			break
		}
		if strings.HasPrefix(event.Check.ExternalID, "production:") {
			// A generic re-run must never start a paid review. Revalidate the
			// specific failed push before accepting the explicit retry action.
			if event.Action == "requested_action" && a.Trunk && s.tracking(a) && shaPattern.MatchString(event.Check.HeadSHA) {
				d, readErr := s.production(r.Context(), a)
				if readErr != nil || d.SHA == "" {
					http.Error(w, "production unavailable", 409)
					return
				}
				_, reason := s.releaseEvidence(r.Context(), a, d.SHA, event.Check.HeadSHA)
				var state *reviewState
				if !errors.As(reason, &state) || state.status != store.ReviewFailed || retryID(d, event.Check.HeadSHA, state.id) != event.Requested.Identifier {
					http.Error(w, "review changed", 409)
					return
				}
				err = s.rerun(r.Context(), state.id, delivery, false, 0, "")
			}
			break
		}
		if event.Action == "rerequested" {
			old, getErr := s.checkJob(r.Context(), a, event.Check.ExternalID)
			if getErr != nil || old.RepositoryID != event.Repository.ID || old.Repository != strings.ToLower(event.Repository.FullName) {
				http.Error(w, "check is not owned by this integration", 403)
				return
			}
			err = s.rerun(r.Context(), old.ID, delivery, false, event.Check.ID, a.ID)
		}
	case "check_suite":
		// "Re-run all checks" reruns this App's suite rather than one check:
		// rerun the latest review of each pull request with a check in the
		// suite. The suite's own checks name them, even for forks, whose
		// suites list no pull requests.
		if event.Action == "rerequested" && event.Suite.App.ID == a.AppID {
			err = s.rerunSuite(r.Context(), a, event.Repository.FullName, event.Repository.ID, event.Suite.ID, delivery)
		}
	}
	if err != nil && !errors.Is(err, store.ErrReviewConflict) {
		http.Error(w, "review could not be accepted; inspect the integration", 409)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

// checkJob finds the review a check names. The TypeScript service used
// numeric IDs: prefix imported IDs with this authenticated App, never
// searching another tenant or App.
func (s *Service) checkJob(ctx context.Context, a App, external string) (Job, error) {
	j, err := s.Review(ctx, external)
	if err != nil {
		if id, e := strconv.ParseInt(external, 10, 64); e == nil && id > 0 {
			j, err = s.Review(ctx, "legacy-"+a.ID+"-"+strconv.FormatInt(id, 10))
		}
	}
	return j, err
}

// rerunSuite is called with s.mu held. It releases the lock while it reads
// the suite from GitHub, so slow requests never block the account's worker
// or owner actions, then revalidates the integration before enqueueing.
func (s *Service) rerunSuite(ctx context.Context, a App, repository string, repositoryID, suite int64, delivery string) error {
	s.mu.Unlock()
	checks, err := s.suiteChecks(ctx, a, repository, suite)
	s.mu.Lock()
	if err != nil {
		return err
	}
	if current, ok := s.config.resolve(a.ID, a.InstallationID, repository); !ok || current.binding() != a.binding() {
		return errors.New("review configuration changed")
	}
	latest := map[string]Job{}
	for _, check := range checks {
		j, err := s.checkJob(ctx, a, check.ExternalID)
		if err != nil || check.App.ID != a.AppID || j.App != a.ID || j.CheckID != check.ID || j.RepositoryID != repositoryID {
			continue
		}
		if old, ok := latest[j.pullKey()]; !ok || j.Created > old.Created {
			latest[j.pullKey()] = j
		}
	}
	for _, j := range latest {
		// One delivery can rerun several pull requests; each keeps its own
		// idempotency key so a redelivery reruns none twice.
		// A redelivery finds already-queued reruns; only other errors count.
		key := fmt.Sprintf("%s/%d", delivery, j.Number)
		if j.Kind != "" {
			key = delivery + "/" + j.pullKey()
		}
		if e := s.rerun(ctx, j.ID, key, false, j.CheckID, a.ID); !errors.Is(e, store.ErrReviewConflict) {
			err = errors.Join(err, e)
		}
	}
	return err
}

// suiteChecks lists every check run in a suite, or fails rather than return
// a partial list.
func (s *Service) suiteChecks(ctx context.Context, a App, repository string, suite int64) ([]checkRun, error) {
	gh, err := s.github.session(ctx, a, repository)
	if err != nil {
		return nil, err
	}
	var checks []checkRun
	path := fmt.Sprintf("/check-suites/%d", suite)
	// An eleventh page is read only to confirm the tenth was the last.
	for page := 1; page <= 11; page++ {
		batch, err := gh.checkPage(ctx, path, page)
		if err != nil {
			return nil, err
		}
		if page == 11 && len(batch) > 0 {
			break
		}
		checks = append(checks, batch...)
		if len(batch) < 100 {
			return checks, nil
		}
	}
	return nil, errors.New("check suite has more than 1,000 check runs")
}
