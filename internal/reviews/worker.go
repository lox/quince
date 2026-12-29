package reviews

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"ampcode.com/lox/quince/internal/store"
	"golang.org/x/sync/errgroup"
)

// StartWhenConnected keeps a signup without an Amp account out of the polling
// loops. The callback launches Run asynchronously and must not block.
func (s *Service) StartWhenConnected(start func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deleted {
		return
	}
	if s.scopedOnly && len(s.config.Credentials) == 0 {
		s.startWorker = start
		return
	}
	start()
}

// Run keeps execution and housekeeping independent, stopping both on shutdown.
func (s *Service) Run(ctx context.Context) error {
	s.mu.Lock()
	if s.deleted {
		s.mu.Unlock()
		return nil
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	s.stopWorker = stop
	s.mu.Unlock()
	group, ctx := errgroup.WithContext(ctx)
	ignorable := func(err error) bool { return err == nil || errors.Is(err, store.ErrReviewConflict) || ctx.Err() != nil }
	group.Go(func() error {
		for ctx.Err() == nil {
			run, err := s.claim(ctx)
			if !ignorable(err) {
				return err
			}
			if run != nil {
				group.Go(func() error {
					if err := run(); !ignorable(err) {
						return err
					}
					return nil
				})
				continue
			}
			if sleep(ctx, time.Second) != nil {
				break
			}
		}
		return nil
	})
	group.Go(func() error {
		lastReconcile := time.Time{}
		for ctx.Err() == nil {
			if err := s.Maintain(ctx); err != nil && !errors.Is(err, store.ErrReviewConflict) && ctx.Err() == nil {
				return err
			}
			if time.Since(lastReconcile) >= 5*time.Minute {
				s.Reconcile(ctx)
				lastReconcile = time.Now()
			}
			if sleep(ctx, time.Minute) != nil {
				break
			}
		}
		return nil
	})
	// A slow deployment check must not delay review recovery or reconciliation.
	group.Go(func() error {
		for ctx.Err() == nil {
			if err := s.refreshProduction(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("refresh production check", "error", err)
			}
			if sleep(ctx, time.Minute) != nil {
				break
			}
		}
		return nil
	})
	err := group.Wait()
	// Recovered slots have no local review goroutine to clean up on shutdown.
	s.mu.Lock()
	var sources []*reviewSource
	for _, active := range s.active {
		sources = append(sources, active.source)
	}
	s.mu.Unlock()
	for _, source := range sources {
		source.close()
	}
	return err
}

// Step runs one complete review synchronously: the integration-test entry point.
func (s *Service) Step(ctx context.Context) error {
	run, err := s.claim(ctx)
	if run == nil {
		return err
	}
	return run()
}

// claim marks the oldest queued review running, unless the account already
// runs accountReviews or that review's pull request already has one, and
// returns the run that executes it in a shared host slot. A nil run means
// nothing can start now.
func (s *Service) claim(ctx context.Context) (run func() error, err error) {
	s.mu.Lock()
	full := len(s.active) >= accountReviews
	s.mu.Unlock()
	if full {
		return nil, nil
	}
	jobs, err := s.decodeAll(s.store.QueuedReviews(ctx, store.ReviewCapacity))
	if err != nil || len(jobs) == 0 {
		return nil, err
	}
	if err := s.slots.Acquire(ctx, 1); err != nil {
		return nil, err
	}
	defer func() {
		if run == nil {
			s.slots.Release(1)
		}
	}()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.active) >= accountReviews {
		return nil, nil
	}
	if blocker, err := s.Blocker(ctx); err != nil || blocker != nil {
		return nil, err
	}
	// A newer head of a PR under review waits: the running review notices it
	// is superseded and stops, and the PR never runs two reviews at once.
	busy := map[string]bool{}
	for _, r := range s.active {
		busy[r.pull] = true
	}
	now := time.Now().Unix()
	i := slices.IndexFunc(jobs, func(j Job) bool { return j.RetryAt <= now && !busy[j.pullKey()] })
	if i < 0 {
		return nil, nil
	}
	j, err := s.Review(ctx, jobs[i].ID)
	if err != nil || j.Status != store.ReviewQueued || j.RetryAt > now {
		return nil, err
	}
	a, ok := s.authorized(j)
	if !ok {
		j.Status, j.Error, j.Completed = store.ReviewCancelled, "Review configuration changed or authorization revoked", time.Now().Unix()
		return nil, s.update(ctx, &j)
	}
	// Each cause is this job's own: a parent's deadline or error is a shutdown.
	timeoutCtx, cancelTimeout := context.WithTimeoutCause(ctx, jobTimeout(j), errTimedOut)
	jobCtx, cancelCause := context.WithCancelCause(timeoutCtx)
	// The cancel recorded in s.active is an explicit stop: owner
	// cancellation, revoked configuration or a superseded PR. A context keeps
	// only its first cause, so stop also records a stop after a shutdown.
	var stop atomic.Bool
	explicit := func() { stop.Store(true); cancelCause(errStopped) }
	release := func() { cancelCause(nil); cancelTimeout() }
	// preflight means no check exists yet; a requeued attempt keeps its check.
	j.Status, j.Phase = store.ReviewRunning, "preflight"
	if j.CheckID != 0 {
		j.Phase = "creating_check"
	}
	// An earlier interrupted attempt's end and message no longer apply.
	j.Completed, j.RetryAt, j.Error = 0, 0, ""
	j.Attempts++
	j.Attempted = time.Now().UnixNano()
	if j.Started == 0 {
		j.Started = j.Attempted
	}
	if err := s.update(ctx, &j); err != nil {
		release()
		return nil, err
	}
	source := &reviewSource{}
	s.active[j.ID] = activeReview{pull: j.pullKey(), cancel: explicit, source: source}
	return func() error {
		defer s.slots.Release(1)
		defer source.close()
		defer func() { release(); s.mu.Lock(); delete(s.active, j.ID); s.mu.Unlock() }()
		if err := s.review(jobCtx, a, &j, &stop); err != nil {
			return err
		}
		// Archive a published review straight away: its orb otherwise keeps
		// billing until the next maintenance pass. That includes a failed second
		// reviewer, which archiving stops. Other outcomes, whose remote thread
		// may still be working, and shutdown stay with maintenance.
		if j.Status != store.ReviewSucceeded || ctx.Err() != nil {
			return nil
		}
		return s.clean(ctx, j)
	}, nil
}

func (s *Service) checkpoint(ctx context.Context, j *Job, phase string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.authorized(*j)
	if !ok {
		return errUnauthorized
	}
	if j.Kind != "" && (phase == "starting_thread" || phase == "publishing") {
		if _, err := s.cursor(ctx, a); err != nil {
			return err
		}
	}
	if phase == "publishing" && j.ReusedFrom != "" {
		latest, err := s.store.LatestEvidence(ctx, j.evidenceKey())
		if err != nil || latest.ID != j.ReusedFrom || latest.Status != store.ReviewSucceeded {
			return errors.New("review evidence changed before publication")
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	j.Phase = phase
	return s.update(ctx, j)
}

// closeCheck closes j's check with the conclusion matching status, failed or
// cancelled, and never its findings, which a failed publication may have left
// in j. It checkpoints first, so a lost close is confirmed by recovery rather
// than resent; with authorize, the checkpoint also requires the review still
// be authorized. It returns the outcome to record: status once closed, failed
// on a definite rejection and unknown when the close may have reached GitHub.
func (s *Service) closeCheck(ctx context.Context, gh *githubSession, j *Job, status, message string, authorize bool) (string, string, error) {
	var err error
	if authorize {
		err = s.checkpoint(ctx, j, "finishing")
	} else {
		j.Phase = "finishing"
		err = s.update(ctx, j)
	}
	if err != nil {
		return "", "", err
	}
	conclusion := "failure"
	if status == store.ReviewCancelled {
		conclusion = "cancelled"
	}
	closing := *j
	closing.Result = nil
	if err := gh.finish(ctx, closing, conclusion, message); err != nil {
		if errors.Is(err, errGitHubRejected) {
			return store.ReviewFailed, err.Error(), nil
		}
		return store.ReviewUnknown, err.Error(), nil
	}
	return status, message, nil
}

// publish sends j's result to its check once the review is still authorized.
// It checkpoints first, so a lost publication is confirmed by recovery and
// its annotations are never resent. It returns the outcome to record:
// succeeded, failed on a definite rejection, or unknown when the result may
// have reached GitHub. An error, such as errUnauthorized, means nothing was sent.
func (s *Service) publish(ctx context.Context, gh *githubSession, j *Job) (string, string, error) {
	if j.ContentOnly && j.Omitted > 0 && j.Conclusion == "success" {
		j.Conclusion = "neutral"
	}
	if err := s.checkpoint(ctx, j, "publishing"); err != nil {
		return "", "", err
	}
	if err := gh.finish(ctx, *j, j.Conclusion, j.Result.Summary); err != nil {
		if errors.Is(err, errPatchExpired) && j.Status == store.ReviewRunning {
			return "", "", err
		}
		if errors.Is(err, errGitHubRejected) {
			return store.ReviewFailed, err.Error(), nil
		}
		return store.ReviewUnknown, "GitHub result publication outcome unknown; annotations will not be replayed.", nil
	}
	return store.ReviewSucceeded, "", nil
}

// Reconcile checks only explicitly mapped/approved repositories, with bounded
// pages and ten new jobs per pass. It never cancels work using a stale listing.
func (s *Service) Reconcile(ctx context.Context) {
	s.mu.Lock()
	apps := s.config.apps()
	s.mu.Unlock()
	queued := 0
	for _, a := range apps {
		if !a.Enabled {
			continue
		}
		for repo := range a.Projects {
			if queued >= 10 || ctx.Err() != nil {
				return
			}
			if !a.allows(repo) {
				continue
			}
			gh, err := s.github.session(ctx, a, repo)
			if err != nil {
				continue
			}
			if a.Trunk && s.reconcileTrunk(ctx, gh, a) {
				queued++
			}
			if a.SkipPR || queued >= 10 {
				continue
			}
			pulls, err := gh.openPulls(ctx)
			if err != nil {
				continue
			}
			for _, p := range pulls {
				updated, err := time.Parse(time.RFC3339, p.UpdatedAt)
				age := time.Since(updated)
				if err != nil || p.Draft || p.State != "open" || age < 5*time.Minute || age > 7*24*time.Hour {
					continue
				}
				j := p.job(repo, p.Base.Repo.ID)
				if !validJob(j) || j.RepositoryID != a.RepositoryID || !strings.EqualFold(p.Base.Repo.FullName, repo) {
					continue
				}
				j.Event = "reconcile.missing_review"
				s.mu.Lock()
				current, ok := s.config.resolve(a.ID, a.InstallationID, repo)
				if ok && current.binding() == a.binding() {
					err = s.enqueue(ctx, a, j)
				} else {
					err = errors.New("configuration changed")
				}
				s.mu.Unlock()
				if err == nil {
					queued++
				}
				if queued >= 10 {
					return
				}
			}
		}
	}
}

// Maintain archives completed threads and records usage outside review slots.
// Unknown external writes stay unknown: recovery must not consume more credits.
func (s *Service) Maintain(ctx context.Context) error {
	if err := s.pollRemote(ctx); err != nil {
		return err
	}
	jobs, err := s.decodeAll(s.store.MaintenanceReviews(ctx, 20))
	if err != nil {
		return err
	}
	// Settle pending acceptances first, within one read budget, so slow
	// cleanup cannot spend it. A pass that runs out starts the next one at
	// the first claim it skipped, so a slow claim cannot starve later ones.
	batch := len(jobs) // cleanup never takes on the extra claim read below
	var pending []int
	for i, j := range jobs {
		if j.Accepted != nil && j.Accepted.Pending && j.Status != store.ReviewQueued && j.Status != store.ReviewRunning {
			pending = append(pending, i)
		}
	}
	s.mu.Lock()
	next := s.acceptNext
	s.mu.Unlock()
	switch at := slices.IndexFunc(pending, func(i int) bool { return jobs[i].ID == next }); {
	case at > 0:
		pending = append(pending[at:], pending[:at]...)
	case at < 0 && next != "":
		// The skipped claim may sit in another cleanup batch: read it first
		// anyway, without adding it to this batch's cleanup.
		if j, err := s.Review(ctx, next); err == nil && j.Accepted != nil && j.Accepted.Pending {
			jobs = append(jobs, j)
			pending = append([]int{len(jobs) - 1}, pending...)
		}
	}
	read, cancel := context.WithTimeout(ctx, acceptRead)
	defer cancel()
	skipped := ""
	for _, i := range pending {
		if read.Err() != nil {
			if skipped == "" {
				skipped = jobs[i].ID
			}
			continue
		}
		if err := s.checkAcceptance(ctx, read, jobs[i]); err != nil {
			return err
		}
		if jobs[i], err = s.Review(ctx, jobs[i].ID); err != nil {
			return err
		}
	}
	s.mu.Lock()
	s.acceptNext = skipped
	s.mu.Unlock()
	for _, j := range jobs[:batch] {
		if ctx.Err() != nil {
			break
		}
		if j.Status == store.ReviewQueued || j.Status == store.ReviewRunning {
			continue
		}
		if err := s.clean(ctx, j); err != nil {
			return err
		}
	}
	return nil
}

// jobTimeout is a review's own time limit. A variable only so tests can shorten it.
var jobTimeout = func(j Job) time.Duration { return time.Duration(j.TimeoutMinutes) * time.Minute }

// Amp allows about 60 usage reads per hour per user, shared with anything else
// using the execution key, so a failed read waits rather than giving up.
var usageRetries = []time.Duration{15 * time.Minute, time.Hour, 2 * time.Hour, 4 * time.Hour}

// clean archives a finished review's threads and records their usage.
func (s *Service) clean(ctx context.Context, j Job) error {
	j.CleanupAt = time.Now().Unix()
	if err := s.update(ctx, &j); err != nil {
		return err
	}
	s.mu.Lock()
	a, ok := s.config.resolve(j.App, j.InstallationID, j.Repository)
	credential := j.ExecutionCredential
	if credential == "" {
		credential = j.App
	} // Pre-v2 jobs used an App-specific key.
	key := s.config.Credentials[credential]
	s.mu.Unlock()
	if key == "" || j.OwnerID != s.owner || hash(key) != j.ExecutionBinding {
		return nil
	}
	if j.Status == store.ReviewUnknown {
		if !ok {
			return nil
		}
		if err := s.recover(ctx, a, key, &j); err != nil {
			return err
		}
		if j.Status == store.ReviewUnknown || j.Status == store.ReviewQueued {
			return nil
		}
	}
	for i := range j.Threads {
		t := &j.Threads[i]
		if !t.Archived {
			if err := s.executor(key, j).Archive(ctx, key, t.ID); err != nil {
				continue
			}
			t.Archived = true
			if err := s.update(ctx, &j); err != nil {
				return err
			}
		}
		if t.Usage == nil && t.UsageError == "" && time.Now().Unix() >= t.UsageRetryAt {
			usage, err := s.executor(key, j).Usage(ctx, key, t.ID)
			if err == nil {
				t.Usage = usage
			} else if errors.Is(err, errScopedUsage) {
				t.UsageError = err.Error()
			} else if t.UsageAttempts++; t.UsageAttempts > len(usageRetries) {
				t.UsageError = "Usage unavailable"
			} else {
				t.UsageRetryAt = time.Now().Add(usageRetries[t.UsageAttempts-1]).Unix()
			}
			if err := s.update(ctx, &j); err != nil {
				return err
			}
		}
	}
	return nil
}

// Cancel is an owner-only browser action; an active execution receives SIGTERM.
// Unknown work can only be resolved after the owner confirms the external state.
func (s *Service) Cancel(ctx context.Context, id string, acknowledge bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, err := s.Review(ctx, id)
	if err != nil {
		return err
	}
	if j.Status != store.ReviewQueued && j.Status != store.ReviewRunning && j.Status != store.ReviewUnapproved && !(j.Status == store.ReviewUnknown && acknowledge) {
		return fmt.Errorf("review is %s", j.Status)
	}
	if r, ok := s.active[id]; ok {
		if r.remote > 0 {
			if j.Phase != "reviewing" {
				return ErrFinishing
			}
			j.Stopped = true
			return s.update(ctx, &j)
		}
		if r.cancel == nil {
			return ErrFinishing
		}
		r.cancel()
		return nil
	}
	j.Status, j.Completed, j.Error = store.ReviewCancelled, time.Now().Unix(), "Cancelled by owner"
	if acknowledge {
		j.Error = "Owner acknowledged external outcome and stopped any old execution"
	}
	err = s.update(ctx, &j)
	if errors.Is(err, store.ErrReviewConflict) {
		return nil
	}
	return err
}

// CloseCheck closes an ended review's GitHub check that is still open, such
// as one left when the owner resolved an unknown outcome, which never touches
// GitHub. It reads the check first and sends only a cancellation, never findings.
func (s *Service) CloseCheck(ctx context.Context, id string) error {
	s.mu.Lock()
	j, err := s.Review(ctx, id)
	var a App
	ok := false
	if err == nil {
		a, ok = s.config.ownsCheck(j)
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if j.Status != store.ReviewFailed && j.Status != store.ReviewCancelled || j.CheckID == 0 {
		return fmt.Errorf("review is %s", j.Status)
	}
	if !ok {
		return errors.New("review not authorized")
	}
	gh, err := s.github.session(ctx, a, j.Repository)
	if err != nil {
		return err
	}
	check, err := gh.check(ctx, j)
	if err != nil {
		return err
	}
	if check.Status == "completed" {
		return errors.New("GitHub check is already closed")
	}
	closing := j
	closing.Result = nil
	return gh.finish(ctx, closing, "cancelled", "This review had already ended; the owner closed its check from Quince.")
}

// Accept passes a blocking review's check for its head, naming who accepted
// the findings and why. It only applies while the PR is still at that head,
// so a new commit gets a normal review that is not accepted.
func (s *Service) Accept(ctx context.Context, id, by, reason string) error {
	reason = strings.TrimSpace(reason)
	if by == "" || reason == "" || utf8.RuneCountInString(reason) > MaxReason {
		return ErrReason
	}
	s.mu.Lock()
	j, err := s.Review(ctx, id)
	var a App
	ok := false
	if err == nil {
		a, ok = s.config.ownsCheck(j)
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if j.Status != store.ReviewSucceeded || j.Conclusion != "failure" || j.Result == nil || j.CheckID == 0 || j.Accepted != nil {
		return errors.New("review has no blocking findings to accept")
	}
	if !ok {
		return errors.New("review not authorized")
	}
	gh, err := s.github.session(ctx, a, j.Repository)
	if err != nil {
		return err
	}
	if current, err := gh.current(ctx, j); err != nil || !current {
		return errors.Join(err, errors.New("pull request has moved on from this review"))
	}
	if check, err := gh.check(ctx, j); err != nil || check.Status != "completed" {
		return errors.Join(err, errors.New("GitHub check is not closed"))
	}
	// Claim the acceptance as pending before writing to GitHub, so a lost
	// response or a second submission never leaves the two disagreeing.
	j.Accepted = &Acceptance{By: by, Reason: reason, At: time.Now().Unix(), Pending: true}
	s.mu.Lock()
	err = s.update(ctx, &j)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	// A closed browser must not stop the write halfway; it is sent once.
	write, cancel := context.WithTimeout(context.WithoutCancel(ctx), acceptWrite)
	defer cancel()
	err = gh.accept(write, j, j.Accepted)
	switch {
	case err == nil:
		return s.settleAcceptance(write, id, j.Accepted.At, true)
	case errors.Is(err, errGitHubRejected):
		return errors.Join(err, s.settleAcceptance(write, id, j.Accepted.At, false))
	default:
		// The update may still land: maintenance reads the check back.
		return err
	}
}

// acceptWrite bounds the one acceptance write, and acceptRead all of one
// maintenance pass's reads of pending acceptances' checks. acceptSettle is
// how long after the claim a check still failing proves the write was lost.
// The last two are variables only so tests can shorten them.
const acceptWrite = 30 * time.Second

var acceptRead, acceptSettle = 10 * time.Second, 5 * time.Minute

// settleAcceptance confirms or releases a pending acceptance. Cleanup can
// save the review concurrently, so a lost revision race reloads and retries
// the local write while the same claim is still pending; GitHub is never
// written again.
func (s *Service) settleAcceptance(ctx context.Context, id string, claimed int64, applied bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for range 3 {
		j, err := s.Review(ctx, id)
		if err != nil || j.Accepted == nil || !j.Accepted.Pending || j.Accepted.At != claimed {
			return err
		}
		if applied {
			j.Accepted.Pending = false
		} else {
			j.Accepted = nil
		}
		if err = s.update(ctx, &j); !errors.Is(err, store.ErrReviewConflict) {
			return err
		}
	}
	return store.ErrReviewConflict
}

// checkAcceptance reads a pending acceptance's check: a neutral check
// confirms it, and a failing one read after the settle period releases it
// so the owner can try again. Unreadable checks stay pending.
// read limits only the GitHub calls, sharing one budget across a maintenance
// pass; the local settlement uses ctx, so a spent budget never fails it.
func (s *Service) checkAcceptance(ctx, read context.Context, j Job) error {
	s.mu.Lock()
	a, ok := s.config.ownsCheck(j)
	s.mu.Unlock()
	if !ok || read.Err() != nil {
		return nil
	}
	gh, err := s.github.session(read, a, j.Repository)
	if err != nil {
		return nil
	}
	// Only a read that started after the settle period can prove a lost
	// write: an earlier read may predate a write that landed since.
	settled := time.Since(time.Unix(j.Accepted.At, 0)) >= acceptSettle
	check, err := gh.check(read, j)
	switch {
	case err != nil:
		return nil
	case check.Conclusion == "neutral":
		return s.settleAcceptance(ctx, j.ID, j.Accepted.At, true)
	case settled && check.Status == "completed":
		return s.settleAcceptance(ctx, j.ID, j.Accepted.At, false)
	}
	return nil
}
