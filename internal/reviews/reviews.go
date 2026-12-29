// Package reviews runs tenant-bound GitHub App reviews in Amp orbs.
package reviews

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"ampcode.com/lox/quince/internal/store"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	"golang.org/x/sync/semaphore"
)

var (
	namePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`)
	shaPattern    = regexp.MustCompile(`^[0-9a-f]{40}$`)
	threadPattern = regexp.MustCompile(`^T-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// App is an ephemeral repository binding resolved from encrypted configuration.
type App struct {
	ID                                string
	AppID, InstallationID             int64
	GitHubOwnerID, RepositoryID       int64
	ExecutionCredential               string
	Owner                             string
	PrivateKey, WebhookSecret, AmpKey string
	Projects                          map[string]string
	Enabled                           bool
	Trunk                             bool     `json:",omitempty"`
	SkipPR                            bool     `json:",omitempty"`
	LocalUser                         string   `json:",omitempty"`
	TrunkRef                          string   `json:",omitempty"`
	TrunkStart                        string   `json:",omitempty"`
	TrunkEpoch                        string   `json:",omitempty"`
	reporter                          Reporter // Deployment settings do not change the review binding.
	FailOn, Visibility                string
	TimeoutMinutes                    int
}

func (a App) allows(repo string) bool {
	owner, _, ok := strings.Cut(strings.ToLower(repo), "/")
	return ok && owner == a.Owner && a.Projects[strings.ToLower(repo)] != ""
}

func (a App) binding() string { return hash(a) }

func hash(v any) string {
	b, _ := json.Marshal(v)
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:])
}

// Context is the PR description and refs frozen at intake, treated as untrusted.
type Context struct{ Title, Body, BaseRef, HeadRef string }

// Contributor records GitHub's live PR metadata, not an assessment of intent.
type Contributor struct {
	Association string `json:"association"`
	Source      string `json:"source"`
	External    bool   `json:"external"`
}

// ShadowRisk describes a proposed extra review, never a dispatch instruction.
type ShadowRisk struct {
	Level            string   `json:"level"`
	Areas            []string `json:"areas,omitempty"`
	WouldEscalate    bool     `json:"would_escalate"`
	PrimaryTriggered *bool    `json:"primary_triggered,omitempty"`
}

// Thread records each execution attempt, including cleanup and separate costs.
type Thread struct {
	ID         string
	Archived   bool
	Usage      *Usage
	UsageError string
	// Failed usage reads back off; UsageError records only the final failure.
	UsageAttempts int
	UsageRetryAt  int64
	Stream        *StreamUsage
}

// StreamUsage is what the CLI stream or HTTP messages reported as soon as an
// attempt ends. It has no cost and may omit work the stream does not carry,
// so it never replaces Amp's billed usage.
type StreamUsage struct {
	InputTokens, OutputTokens, Turns int64
	Model, ReasoningEffort           string
	ModelMismatch                    bool
}

// Usage separates billed Amp credits from an optional provider-price estimate.
type Usage struct {
	CostUSD                             float64
	ProviderEstimateUSD                 *float64
	InputTokens, OutputTokens, Requests int64
	SubscriptionUsed                    bool
}

// Job is a frozen review request with durable execution checkpoints.
type Job struct {
	ID, App, Binding, OwnerID             string
	InstallationID, RepositoryID          int64
	Repository                            string
	Number                                int
	Kind                                  string         `json:",omitempty"`
	TrunkEpoch                            string         `json:",omitempty"`
	ContentOnly                           bool           `json:",omitempty"`
	BaseTree, HeadTree                    string         `json:",omitempty"`
	Evidence, ResultDigest, ReusedFrom    string         `json:",omitempty"`
	PolicyDigest, SourceDigest, Submitter string         `json:",omitempty"`
	PrimaryPin                            *reviewerPin   `json:",omitempty"` // Absent on pre-pin projectless launches.
	MCPSource                             bool           `json:",omitempty"` // Older threads still carry the pinned pack client.
	Attestation                           *dsse.Envelope `json:",omitempty"`
	LocalThread                           string         `json:",omitempty"`
	NoChange                              bool           `json:",omitempty"`
	BaseSHA, HeadSHA, Project             string
	MergeBase                             string       `json:",omitempty"`
	Author                                string       `json:",omitempty"`
	ApprovedAt                            int64        `json:",omitempty"`
	Contributor                           *Contributor `json:",omitempty"`
	ShadowRisk                            *ShadowRisk  `json:",omitempty"`
	Context                               Context
	Event, Delivery, Status, Phase, Error string
	CheckID                               int64
	Threads                               []Thread
	Attempts                              int
	Created, Completed, CleanupAt         int64
	// Started is the first claim (Unix nanoseconds), separating queue time
	// from run time. Restart requeues keep it; reruns reset it. Attempted is
	// the latest claim, from which recovery counts the job timeout.
	Started, Attempted int64
	RetryAt            int64 `json:",omitempty"` // Earliest trunk preflight retry, in Unix seconds.
	// Stopped records that an owner stop or the job timeout ended an
	// attempt whose Amp outcome is unknown: recovery stops its threads and
	// closes the check rather than publishing a late answer.
	Stopped bool `json:",omitempty"`
	// Pauses records each time this review's unknown outcome paused the
	// account's queue (see Blocker). Reviews before Pauses existed have none.
	Pauses []Pause `json:",omitempty"`
	// Previous is the PR's latest successful review when this job was queued,
	// so the prompt can focus on what changed since. Reruns review in full.
	Previous *Previous `json:",omitempty"`
	Result   *Result
	// Escalation is set when a second reviewer ran after the first.
	Escalation *Escalation `json:",omitempty"`
	// Accepted is set when the owner accepted a blocking review's findings,
	// which passed its check for this head only.
	Accepted                          *Acceptance `json:",omitempty"`
	Conclusion                        string
	Omitted                           int
	FailOn, Visibility, PromptVersion string
	TimeoutMinutes                    int
	// Cleanup never borrows a replacement execution identity's credential.
	ExecutionBinding    string
	ExecutionCredential string
	Revision            int64 `json:"-"`
}

// Amp agent modes registered by docs/reviews/pinned-models.js.
const (
	ReviewMode     = "quince"
	EscalationMode = "quince-escalate"
)

// Escalation records whether the second reviewer found anything the first
// did not, so the escalation rule can be judged on production reviews.
// Early runs start with the first reviewer on large diffs; Unneeded means
// the first review did not escalate, so the early run was stopped.
type Escalation struct {
	Early    bool     `json:",omitempty"`
	Unneeded bool     `json:",omitempty"`
	Threads  []string `json:",omitempty"`
	Added    int      `json:",omitempty"`
	Error    string   `json:",omitempty"`
}

// MaxReason caps an acceptance reason in characters; the form matches it.
const MaxReason = 200

// ErrReason rejects an acceptance without a reason of at most MaxReason characters.
var ErrReason = errors.New("accepting findings needs a reason")

// Acceptance names who accepted a review's blocking findings and why.
type Acceptance struct {
	By, Reason string
	At         int64
	// Pending means the check update was claimed but GitHub has not yet
	// confirmed it. Maintenance settles it by reading the check, never by
	// sending the update again.
	Pending bool `json:",omitempty"`
}

// Previous holds an earlier review's head and published findings.
type Previous struct {
	HeadSHA  string
	Findings []Finding
}

// Cost totals every attempt's recorded usage. Known and Estimates count the
// attempts that reported each figure, so missing usage never looks free.
type Cost struct {
	Credits, ProviderEstimate float64
	Known, Estimates          int
}

func (j Job) Cost() Cost {
	var c Cost
	for _, t := range j.Threads {
		if t.Usage == nil {
			continue
		}
		c.Known++
		c.Credits += t.Usage.CostUSD
		if t.Usage.ProviderEstimateUSD != nil {
			c.Estimates++
			c.ProviderEstimate += *t.Usage.ProviderEstimateUSD
		}
	}
	return c
}

// Pause spans Unix nanoseconds; End is 0 while the pause continues.
type Pause struct {
	Start, End int64
	Resumed    bool `json:",omitempty"` // The same attempt kept running remotely.
}

// trackPause opens a pause when the review is unknown and closes it once
// resolved. Completed is when the worker or recovery recorded the unknown
// outcome; only a crash leaves it unset, when RecoverReviews marks running
// reviews unknown in the store at restart, so their pause starts then.
func (j *Job) trackPause(now time.Time, restarted int64) {
	open := len(j.Pauses) > 0 && j.Pauses[len(j.Pauses)-1].End == 0
	switch {
	case j.Status == store.ReviewUnknown && !open:
		j.Pauses = append(j.Pauses, Pause{Start: cmp.Or(j.Completed*int64(time.Second), restarted, now.UnixNano())})
	case j.Status != store.ReviewUnknown && open:
		j.Pauses[len(j.Pauses)-1].End = now.UnixNano()
		j.Pauses[len(j.Pauses)-1].Resumed = j.Status == store.ReviewRunning
	}
}

// Timing splits a review's time between waiting in the queue and reviewing,
// measured to now while unfinished. Waited and Ran say which part is known:
// reviews recorded before Started existed have neither, and a queued review
// has only its wait so far.
type Timing struct {
	Queued, Running time.Duration
	Waited, Ran     bool
}

func (j Job) Timing(now time.Time) Timing {
	created := time.Unix(0, max(j.Created, j.ApprovedAt))
	if j.Status == store.ReviewQueued {
		return Timing{Queued: max(0, now.Sub(created)), Waited: true}
	}
	if j.Started == 0 {
		return Timing{}
	}
	// Restart recovery requeues only work Amp never received, so the latest
	// claim starts the review and earlier attempts count as waiting.
	claimed := time.Unix(0, cmp.Or(j.Attempted, j.Started))
	end := now
	if j.Completed > 0 && j.Status != store.ReviewRunning {
		end = time.Unix(j.Completed, 0)
	}
	// Resolving an unknown outcome rewrites Completed; the latest attempt
	// stopped when it became unknown. Earlier attempts' pauses closed before
	// the claim; a current one may start up to a second before it, as
	// Completed is in whole seconds.
	for _, p := range j.Pauses {
		if !p.Resumed && (p.End == 0 || p.End > claimed.UnixNano()) && p.Start < end.UnixNano() {
			end = time.Unix(0, p.Start)
			break
		}
	}
	return Timing{Queued: max(0, claimed.Sub(created)), Running: max(0, end.Sub(claimed)), Waited: true, Ran: true}
}

func (j Job) headKey() string {
	if j.Kind != "" {
		return hash([]any{j.RepositoryID, j.TrunkEpoch, j.Kind, j.Context.HeadRef, j.HeadSHA})
	}
	return hash([]any{j.RepositoryID, j.Number, j.HeadSHA})
}
func (j Job) pullKey() string {
	if j.Kind == "trunk" {
		return hash([]any{j.RepositoryID, j.TrunkEpoch, j.BaseSHA})
	}
	if j.Kind != "" {
		return hash([]any{j.headKey(), j.BaseSHA})
	}
	return hash([]any{j.RepositoryID, j.Number})
}

func (j Job) dispatched() bool {
	return j.Phase == "starting_thread" || j.Phase == "reviewing" || j.Phase == "escalating"
}

func (j Job) attemptDeadline() time.Time {
	return time.Unix(0, max(j.Started, j.Attempted)).Add(jobTimeout(j))
}

func (j Job) needsThreadCleanup() bool {
	return slices.ContainsFunc(j.Threads, func(t Thread) bool { return !t.Archived || t.Usage == nil && t.UsageError == "" })
}

func (j Job) record() store.ReviewRecord {
	b, _ := json.Marshal(j)
	pending := j.Status != store.ReviewQueued && j.Status != store.ReviewRunning && j.needsThreadCleanup()
	pending = pending || j.Accepted != nil && j.Accepted.Pending
	return store.ReviewRecord{ID: j.ID, Scope: j.App, Delivery: j.Delivery, Head: j.headKey(), Pull: j.pullKey(), Evidence: j.Evidence, Status: j.Status, Created: j.Created, Revision: j.Revision, Payload: b, Cleanup: pending, MaintenanceAt: j.CleanupAt}
}

// decode opens a stored review, refusing one whose identity or owner does
// not match its record and this account.
func (s *Service) decode(r store.ReviewRecord) (Job, error) {
	var j Job
	err := json.Unmarshal(r.Payload, &j)
	if err == nil && (j.ID != r.ID || j.App != r.Scope || j.headKey() != r.Head || j.pullKey() != r.Pull) {
		err = errors.New("review identity mismatch")
	}
	if err == nil && j.OwnerID != s.owner {
		err = errors.New("review owner mismatch")
	}
	// Older jobs included internal diagnostics in the published text. Strip
	// only Quince's exact suffix so history and re-publication agree.
	if j.Attestation == nil && j.Result != nil && j.Escalation != nil && j.Escalation.Added > 0 {
		note := fmt.Sprintf("\n\n_A second reviewer, run because this review found two or more high or critical issues, added %d finding(s)._", j.Escalation.Added)
		j.Result.Summary = strings.TrimSuffix(j.Result.Summary, note)
	}
	if j.Error == "Interrupted during the second review; recovery publishes the first review once its threads stop." {
		j.Error = "Review interrupted. Recovery finishes the review once its threads stop."
	}
	j.Status, j.Revision = r.Status, r.Revision
	j.trackPause(time.Now(), s.restarted)
	return j, err
}

func (s *Service) decodeAll(records []store.ReviewRecord, err error) ([]Job, error) {
	if err != nil {
		return nil, err
	}
	jobs := make([]Job, 0, len(records))
	for _, r := range records {
		j, err := s.decode(r)
		if err != nil {
			return nil, err
		}
		jobs = append(jobs, j)
	}
	return jobs, nil
}

// accountReviews is how many reviews one account runs at once, regardless of
// its App count. With three host slots it leaves one for another account or an
// early second reviewer.
const accountReviews = 2

// Service is isolated to one immutable customer and encrypted account store.
type Service struct {
	deleted     bool
	stopWorker  context.CancelFunc
	startWorker func()
	scopedOnly  bool
	mu          sync.Mutex
	owner       string
	signingKey  ed25519.PrivateKey
	store       *store.Store
	config      Configuration
	pending     pendingState
	amp         Executor
	scoped      httpAmp
	github      *GitHub
	slots       *semaphore.Weighted
	// active holds running reviews by job ID; at most one per pull request.
	active map[string]activeReview
	// restarted is when New marked interrupted reviews unknown (Unix nanoseconds).
	restarted int64
	// acceptNext is the first pending acceptance the last maintenance pass
	// had no read budget left for; the next pass reads it first.
	acceptNext string
	// First observation of a missing range, keyed by repository assignment.
	trunkGaps map[string]string
	// Optional production check for the primary account, set before Run.
	productionRepo, deployerID int64
	coverage                   map[int64]Coverage
}

// activeReview's cancel is an explicit stop: owner cancellation, revoked
// configuration or a superseded PR. Shutdown and timeout lack its cause. It is
// nil once the review is finishing, when a stop can no longer apply.
type activeReview struct {
	pull   string
	cancel context.CancelFunc
	source *reviewSource
	// Remote reviewers still running after a restart, polled by Maintain.
	remote int64
}

// New loads an account's configuration and fences interrupted workers. The
// shared FIFO semaphore bounds host execution without letting one account fill it.
func New(ctx context.Context, owner string, st *store.Store, amp Executor, github *GitHub, slots *semaphore.Weighted) (*Service, error) {
	if owner == "" || amp == nil || github == nil || slots == nil {
		return nil, errors.New("reviews requires an owner and execution backends")
	}
	s := &Service{owner: owner, store: st, amp: amp, github: github, slots: slots, active: map[string]activeReview{}}
	if marker, err := st.LoadToken(ctx, store.KeyCustomerDeleted); err != nil {
		return nil, err
	} else if marker != nil {
		s.deleted = true
		s.config = emptyConfiguration()
		return s, nil
	}
	b, err := st.LoadToken(ctx, store.KeyReviewsConfig)
	if err != nil {
		return nil, err
	}
	s.config, err = readConfiguration(b)
	if err != nil {
		return nil, errors.New("invalid reviews configuration")
	}
	if err := st.IndexInstallations(ctx, s.config.installationIDs()); err != nil {
		return nil, err
	}
	if b, err = st.LoadToken(ctx, store.KeyReviewsPending); err != nil {
		return nil, err
	}
	if s.pending, err = readPending(b); err != nil {
		return nil, errors.New("invalid pending reviews state")
	}
	if s.signingKey, err = signingKey(ctx, st); err != nil {
		return nil, err
	}
	s.restarted = time.Now().UnixNano()
	if err := st.RecoverReviews(ctx); err != nil {
		return nil, err
	}
	if err := s.resumeReviews(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// Route identifies this account in webhook URLs; it is a routing hint, not auth.
func (s *Service) Route() string { return hash(s.owner) }

func validRepository(repo string) bool {
	owner, name, ok := strings.Cut(repo, "/")
	return ok && namePattern.MatchString(owner) && namePattern.MatchString(name) && name != "." && name != ".."
}

// authorized applies the configuration's authorizes rule to this account's review.
func (s *Service) authorized(j Job) (App, bool) {
	a, ok := s.config.authorizes(j)
	return a, ok && j.OwnerID == s.owner
}

func (s *Service) update(ctx context.Context, j *Job) error {
	j.trackPause(time.Now(), s.restarted)
	if err := s.store.UpdateReview(ctx, j.record()); err != nil {
		return err
	}
	j.Revision++
	return nil
}

// HistoryFilter narrows history. Zero fields match everything; Number
// matches one pull request exactly.
type HistoryFilter struct {
	Repository, Status string
	Number             int
}

// History returns this account's newest 100 matching records, with no
// credentials. A filter searches all stored history.
func (s *Service) History(ctx context.Context, f HistoryFilter) ([]Job, error) {
	if f.Repository == "" && f.Number == 0 {
		return s.list(ctx, f.Status, 100)
	}
	// Repository and number live in the encrypted payload, so scan it all,
	// keeping only the newest 100 matches: history is never deleted.
	newer := func(a, b Job) int { return cmp.Or(cmp.Compare(b.Created, a.Created), strings.Compare(b.ID, a.ID)) }
	jobs := make([]Job, 0, 101)
	err := s.store.VisitReviews(ctx, 0, math.MaxInt64, func(r store.ReviewRecord) error {
		j, err := s.decode(r)
		if err != nil {
			return err
		}
		if (f.Status == "" || j.Status == f.Status) && (f.Repository == "" || j.Repository == f.Repository) && (f.Number == 0 || j.Number == f.Number) {
			i, _ := slices.BinarySearchFunc(jobs, j, newer)
			if i < 100 {
				jobs = slices.Insert(jobs, i, j)[:min(len(jobs)+1, 100)]
			}
		}
		return nil
	})
	return jobs, err
}

func (s *Service) list(ctx context.Context, status string, limit int) ([]Job, error) {
	return s.decodeAll(s.store.Reviews(ctx, status, 0, limit))
}

// Blocker returns the unresolved outcome that pauses this account's queue,
// or nil. An unknown launch may still be spending credits remotely, so a
// disconnected account must not accumulate orbs by moving on to other PRs.
func (s *Service) Blocker(ctx context.Context) (*Job, error) {
	unknown, err := s.list(ctx, store.ReviewUnknown, 1)
	if err != nil || len(unknown) == 0 {
		return nil, err
	}
	return &unknown[0], nil
}

// Counts returns how many of this account's reviews are in each status.
func (s *Service) Counts(ctx context.Context) (map[string]int, error) {
	return s.store.ReviewCounts(ctx)
}

// Review returns one of this account's reviews by ID.
func (s *Service) Review(ctx context.Context, id string) (Job, error) {
	r, err := s.store.Review(ctx, id)
	if err != nil {
		return Job{}, err
	}
	return s.decode(r)
}

func (s *Service) enqueue(ctx context.Context, a App, j Job) error {
	// A protected branch has one successor per push boundary. An aggregate
	// reserves both ends, even if its original webhooks arrive much later.
	if j.Kind == "trunk" && j.Event != "check_run.rerequested" {
		rows, err := s.store.PullReviews(ctx, a.ID, j.pullKey(), "", 1)
		if err != nil {
			return err
		}
		if len(rows) != 0 {
			return store.ErrReviewConflict
		}
	}
	j.Author, j.ApprovedAt = "", 0
	j.Contributor, j.ShadowRisk = nil, nil
	j.ID, j.App, j.OwnerID, j.Binding = rand.Text(), a.ID, s.owner, a.binding()
	j.InstallationID, j.Project = a.InstallationID, a.Projects[strings.ToLower(j.Repository)]
	j.Status, j.Created, j.Revision = store.ReviewQueued, time.Now().UnixNano(), 1
	j.FailOn, j.Visibility, j.TimeoutMinutes = a.FailOn, a.Visibility, a.TimeoutMinutes
	j.ExecutionBinding = hash(a.AmpKey)
	j.ExecutionCredential = a.ExecutionCredential
	j.PromptVersion = "gateway-review-v2"
	// With both triggers enabled, review the full diff so a matching push can reuse it.
	j.ContentOnly = j.Kind != "" || a.Trunk
	if j.ContentOnly {
		j.PromptVersion = contentVersion
		// Mask the previous answer from admission, even when a rerun of a
		// reused check fails before the worker can fetch either tree.
		if j.Event == "check_run.rerequested" && j.BaseTree != "" && j.HeadTree != "" {
			j.Evidence = j.evidenceKey()
		}
	}
	if !j.ContentOnly && j.Event != "check_run.rerequested" {
		previous, err := s.previous(ctx, j)
		if err != nil {
			return err
		}
		j.Previous = previous
	}
	if j.Event == "reconcile.missing_review" {
		j.Delivery = "reconcile:" + j.ID
	}
	// Keep the existing head index readable. The target branch, unlike its
	// moving tip, is part of the comparison and lives in the encrypted job.
	checkLatest := j.Event == "reconcile.missing_review" || j.Event == "pull_request.edited" || j.Event == "pull_request.synchronize" || j.Kind != "" && j.Event != "check_run.rerequested"
	return s.store.InsertReview(ctx, j.record(), func(r store.ReviewRecord) error {
		active := r.Status == store.ReviewQueued || r.Status == store.ReviewRunning || r.Status == store.ReviewUnapproved || r.Status == store.ReviewUnknown
		if !active && !checkLatest {
			return nil
		}
		old, err := s.decode(r)
		if err != nil {
			return err
		}
		if j.Kind == "trunk" {
			return store.ErrReviewConflict
		}
		// A stale delivery rejected before creating a check didn't replace
		// the previous comparison. Otherwise only the latest target counts,
		// so switching back to an earlier branch can replace its check too.
		if old.Status == store.ReviewCancelled && old.CheckID == 0 && old.Error == superseded.message {
			return nil
		}
		// A delayed webhook can leave a different target queued ahead of
		// the current one. It hasn't displaced the last check yet.
		if !active || old.CheckID != 0 || old.Status == store.ReviewUnapproved || old.ApprovedAt != 0 {
			checkLatest = false
		}
		if old.Context.BaseRef == j.Context.BaseRef || old.Context.BaseRef == "" {
			return store.ErrReviewConflict
		}
		return nil
	})
}

// previous returns the pull request's latest successful review when it
// reviewed another head.
func (s *Service) previous(ctx context.Context, j Job) (*Previous, error) {
	records, err := s.store.PullReviews(ctx, j.App, j.pullKey(), store.ReviewSucceeded, 1)
	if err != nil || len(records) == 0 {
		return nil, err
	}
	old, err := s.decode(records[0])
	if err != nil {
		return nil, err
	}
	// An unchanged head (reopened, ready for review) has no interdiff;
	// an older head's findings would drop the latest review's.
	if old.Result == nil || old.HeadSHA == j.HeadSHA || !shaPattern.MatchString(old.HeadSHA) {
		return nil, nil
	}
	if old.Context.BaseRef != "" && old.Context.BaseRef != j.Context.BaseRef {
		return nil, nil
	}
	// Legacy imports have only the published result. For recorded executions,
	// don't carry context across account or project changes.
	if old.ExecutionBinding != "" && old.ExecutionBinding != j.ExecutionBinding || old.Project != "" && old.Project != j.Project {
		return nil, nil
	}
	return &Previous{HeadSHA: old.HeadSHA, Findings: old.Result.Findings}, nil
}

func validJob(j Job) bool {
	return j.RepositoryID > 0 && (j.Number > 0 || j.Kind == "trunk") && validRepository(j.Repository) && shaPattern.MatchString(j.BaseSHA) && shaPattern.MatchString(j.HeadSHA) && len(j.Context.Title) > 0 && len(j.Context.Title) <= 1024 && len(j.Context.Body) <= 65536 && len(j.Context.BaseRef) > 0 && len(j.Context.BaseRef) <= 1000 && len(j.Context.HeadRef) > 0 && len(j.Context.HeadRef) <= 1000
}

// Approve releases only the frozen job the owner inspected. The worker checks
// the live PR again before creating a check or spending credits.
func (s *Service) Approve(ctx context.Context, id, head string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, err := s.Review(ctx, id)
	if err != nil {
		return err
	}
	if _, ok := s.authorized(j); !ok || j.Status != store.ReviewUnapproved || j.HeadSHA != head {
		return errors.New("review not awaiting approval for this commit and assignment")
	}
	counts, err := s.store.ReviewCounts(ctx)
	if err != nil {
		return err
	}
	if counts[store.ReviewQueued]+counts[store.ReviewRunning] >= store.ReviewCapacity {
		return errors.New("review queue capacity reached")
	}
	j.Status, j.ApprovedAt = store.ReviewQueued, time.Now().UnixNano()
	return s.update(ctx, &j)
}

// Rerun creates a new check using the exact original coordinates and PR context.
// Unknown outcomes require explicit operator acknowledgement, never auto-replay.
func (s *Service) Rerun(ctx context.Context, id, delivery string, acknowledge bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rerun(ctx, id, delivery, acknowledge, 0, "")
}

func (s *Service) rerun(ctx context.Context, id, delivery string, ack bool, checkID int64, app string) error {
	j, err := s.Review(ctx, id)
	if err != nil {
		return err
	}
	a, ok := s.config.admits(j)
	if !ok || (app != "" && (app != j.App || checkID != j.CheckID)) {
		return errors.New("review not authorized")
	}
	if !validJob(j) {
		return errors.New("historical review lacks frozen PR context; request a new review from the current PR instead")
	}
	if j.Status == store.ReviewQueued || j.Status == store.ReviewRunning || j.Status == store.ReviewUnapproved || j.Status == store.ReviewUnknown && !ack {
		return errors.New("review is active or its outcome needs operator acknowledgement")
	}
	if j.Status == store.ReviewUnknown {
		j.Status, j.Error, j.Completed = store.ReviewCancelled, "Owner acknowledged external outcome before rerun", time.Now().Unix()
		if err := s.update(ctx, &j); err != nil {
			return err
		}
	}
	j.ID, j.CheckID, j.Threads, j.Result, j.Attempts, j.Error, j.Phase, j.Conclusion, j.Completed, j.CleanupAt, j.Started, j.Attempted, j.Stopped, j.Previous, j.Escalation, j.Accepted = "", 0, nil, nil, 0, "", "", "", 0, 0, 0, 0, false, nil, nil, nil
	j.Delivery, j.Event, j.Pauses, j.RetryAt = delivery, "check_run.rerequested", nil, 0
	j.ReusedFrom, j.ResultDigest, j.NoChange, j.Omitted = "", "", false, 0
	j.Evidence, j.LocalThread = "", ""
	j.Attestation, j.SourceDigest, j.PolicyDigest, j.Submitter = nil, "", "", ""
	j.PrimaryPin = nil
	j.MCPSource = false
	return s.enqueue(ctx, a, j)
}

func (j Job) String() string {
	if j.Kind != "" {
		return fmt.Sprintf("%s %s %.8s..%.8s", j.Repository, j.Kind, j.BaseSHA, j.HeadSHA)
	}
	return fmt.Sprintf("%s#%d", j.Repository, j.Number)
}
