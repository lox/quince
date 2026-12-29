package reviews

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"ampcode.com/lox/quince/internal/store"
)

// outcome is how an attempt ended, decided by the step that knows why:
// succeeded once published and saved; failed or cancelled to close the check
// with that conclusion; unknown when an external write or Amp run may have
// happened, for recovery to resolve. gh is the attempt's GitHub session, if
// it opened one, and rejected means GitHub definitely refused the
// publication, so finish must not try to close the check again.
type outcome struct {
	status, message string
	gh              *githubSession
	rejected        bool
}

// incomplete is the outcome of a step that ended without saying why.
const incomplete = "Review could not complete. Check the review history in Quince before rerunning."

func failed(gh *githubSession, message string) outcome {
	return outcome{status: store.ReviewFailed, message: message, gh: gh}
}

var superseded = outcome{status: store.ReviewCancelled, message: "PR is closed, draft, transferred or superseded."}

// review runs one claimed attempt and records its outcome. An error means
// the outcome could not be saved; the last checkpoint is left for recovery.
func (s *Service) review(ctx context.Context, a App, j *Job, stop *atomic.Bool) error {
	j.Escalation = nil
	j.Contributor, j.ShadowRisk = nil, nil
	o, changed := s.prepare(ctx, a, j)
	if o.status == "" {
		r := &reviewRun{s: s, ctx: ctx, a: a, j: j, gh: o.gh}
		o = r.run(changed)
	}
	return s.finish(ctx, a, j, stop, o)
}

// prepare does everything before Amp is dispatched: it confirms the PR is
// still current, creates the check, fetches the frozen comparison and
// confirms the Amp project, then checkpoints the launch. An empty status
// means the review may launch.
func (s *Service) prepare(ctx context.Context, a App, j *Job) (outcome, map[string]map[int]bool) {
	gh, err := s.github.session(ctx, a, j.Repository)
	if err == nil && j.Kind == "trunk" {
		err = s.verifyPush(ctx, gh, a, *j)
	}
	if err != nil {
		// Only retry before a check write or an Amp launch is possible.
		if j.Kind == "trunk" && j.CheckID == 0 && j.Attempts < 3 && errors.Is(err, errGitHubUnavailable) {
			return outcome{status: store.ReviewQueued, message: err.Error()}, nil
		}
		return failed(gh, err.Error()), nil
	}
	if j.Kind == "" {
		p, current, err := gh.currentPull(ctx, *j)
		if err != nil {
			return failed(gh, err.Error()), nil
		}
		if !current {
			o := superseded
			o.gh = gh
			return o, nil
		}
		// Only a live head can retire the previous request. Webhooks can arrive
		// out of order, and the worker serializes claims for each pull request.
		pending, err := s.decodeAll(s.store.PullReviews(ctx, j.App, j.pullKey(), store.ReviewUnapproved, 1))
		if err != nil {
			return failed(gh, incomplete), nil
		}
		if len(pending) != 0 {
			old := pending[0]
			old.Status, old.Error, old.Completed = store.ReviewCancelled, superseded.message, time.Now().Unix()
			if err := s.update(ctx, &old); err != nil && !errors.Is(err, store.ErrReviewConflict) {
				return failed(gh, incomplete), nil
			}
		}
		source := "unknown"
		if p.Head.Repo.ID == p.Base.Repo.ID {
			source = "same_repository"
		} else if p.Head.Repo.ID != 0 {
			source = "fork"
		}
		external := !p.trusted()
		j.Contributor = &Contributor{Association: p.Association, Source: source, External: external}
		if external && j.ApprovedAt == 0 {
			// A recovered check cannot stay in progress while waiting for an owner.
			if j.CheckID != 0 {
				return outcome{status: store.ReviewCancelled, message: "Contributor requires approval. Request a fresh review.", gh: gh}, nil
			}
			j.Author = p.User.Login
			return outcome{status: store.ReviewUnapproved, gh: gh}, nil
		}
	}
	if j.CheckID == 0 {
		if err := s.checkpoint(ctx, j, "creating_check"); err != nil {
			return failed(gh, incomplete), nil
		}
		if j.CheckID, err = gh.createCheck(ctx, *j); err != nil {
			if errors.Is(err, errGitHubRejected) {
				return failed(gh, err.Error()), nil
			}
			return outcome{status: store.ReviewUnknown, message: "GitHub check creation outcome unknown; no automatic retry.", gh: gh}, nil
		}
	}
	// The frozen comparison bounds annotations and sizes the diff. Fetch it
	// before the launch checkpoint, so a crash here still requeues the job.
	changed, err := gh.changed(ctx, j)
	if err != nil {
		return failed(gh, err.Error()), nil
	}
	j.PolicyDigest = j.policyDigest()
	if j.ContentOnly {
		if err := s.resolveEvidence(ctx, gh, j, changed); err != nil {
			return failed(gh, err.Error()), nil
		}
		if j.ReusedFrom != "" || j.NoChange {
			current, err := gh.current(ctx, *j)
			if err != nil {
				return failed(gh, err.Error()), nil
			}
			if !current {
				return outcome{status: store.ReviewCancelled, message: "Review target changed.", gh: gh}, nil
			}
			return s.complete(ctx, gh, j), nil
		}
	}
	if scopedToken(a.AmpKey) {
		if _, err := s.scoped.actor(ctx, a.AmpKey); err != nil {
			return failed(gh, "Could not verify the scoped Amp service account. Check its token and four thread permissions."), nil
		}
		// Recovery must check the pin we dispatched, even across upgrades.
		j.PrimaryPin = new(projectlessModels[ReviewMode])
		j.MCPSource = true
	} else if err := s.amp.Project(ctx, a.AmpKey, j.Project); err != nil {
		// Retry the read once before dispatch. A launch into a missing project
		// looks like a lost thread and would pause the whole account.
		if err := s.amp.Project(ctx, a.AmpKey, j.Project); err != nil {
			return failed(gh, "Could not confirm Amp project "+j.Project+" for the review execution key: it may not exist, or Amp was unreachable. Check the repository's project mapping, then rerun."), nil
		}
	}
	if err := s.checkpoint(ctx, j, "starting_thread"); err != nil {
		// No Amp dispatch occurred; finish closes the known check.
		return failed(gh, incomplete), nil
	}
	return outcome{gh: gh}, changed
}

// reviewRun is one dispatched attempt. The first and second reviewers run
// concurrently and both record threads and usage in j, so they hold mu.
type reviewRun struct {
	s   *Service
	ctx context.Context
	a   App
	j   *Job
	gh  *githubSession
	mu  sync.Mutex
}

// run executes the first reviewer, escalates to the second when needed and
// publishes the result. Every return has stopped both reviewers and the
// live-state poll, so finish can read j alone.
func (r *reviewRun) run(changed map[string]map[int]bool) outcome {
	ctx, j, gh := r.ctx, r.j, r.gh
	stopWatch := r.watch()
	defer stopWatch()
	var second *secondReviewer
	defer func() {
		if second != nil {
			second.cancel()
			second.wait()
		}
	}()
	// Escalate only with time left to run the second reviewer and publish.
	timeToEscalate := func() bool {
		_, ok := EscalationDeadline(ctx)
		return ok
	}
	snapshot := *j
	// Start alongside the first reviewer only with a spare host slot;
	// otherwise a large diff escalates after the first review as usual. A
	// re-review whose previous review would not have escalated rarely does.
	previousEscalated := j.Previous == nil || Escalate(Result{Findings: j.Previous.Findings})
	if changedLines(changed) >= earlyEscalationLines && previousEscalated && timeToEscalate() && r.s.slots.TryAcquire(1) {
		j.Escalation = &Escalation{Early: true}
		second = r.startSecond(true)
	}
	text, err := r.s.executor(r.a.AmpKey, snapshot).Execute(ctx, r.a.AmpKey, ReviewMode, snapshot, r.onThread(false), r.onUsage)
	if err != nil {
		o := failed(gh, err.Error())
		if errors.Is(err, errAmbiguous) {
			o.status = store.ReviewUnknown
		}
		if errors.Is(err, errCancelled) {
			o.status = store.ReviewCancelled
		}
		return o
	}
	result, err := ParseResult(text)
	if err != nil {
		return failed(gh, err.Error())
	}
	first, omitted := snapshot.anchor(result, changed)
	result = first.Single()
	conclusion := result.conclusion(j.FailOn)
	triggered := Escalate(first)
	escalated := triggered && (second != nil || timeToEscalate())
	r.mu.Lock()
	if j.ShadowRisk != nil {
		// An early reviewer may still hold the original snapshot.
		risk := *j.ShadowRisk
		risk.PrimaryTriggered = &triggered
		j.ShadowRisk = &risk
	}
	if escalated {
		// Save the first review so restart recovery can publish it alone.
		// Keep the full candidate set in memory only, for overlap detection.
		j.Result, j.Conclusion, j.Omitted = &result, conclusion, omitted
		if j.Escalation == nil {
			j.Escalation = &Escalation{}
		}
		err = r.s.checkpoint(ctx, j, "escalating")
	}
	r.mu.Unlock()
	if escalated {
		if err != nil {
			return failed(gh, incomplete)
		}
		if second == nil {
			second = r.startSecond(false)
		}
	} else if second != nil {
		// Started early but not needed: stop it. Cleanup archives its thread.
		second.cancel()
	}
	var extra answer
	if second != nil {
		extra = second.wait()
	}
	stopWatch()
	if ctx.Err() != nil {
		return outcome{status: store.ReviewCancelled, message: "Review cancelled, superseded, timed out or configuration changed.", gh: gh}
	}
	// The poll can miss a close in its last interval.
	current, err := gh.current(ctx, *j)
	if err != nil {
		return failed(gh, err.Error())
	}
	if !current {
		o := superseded
		o.gh = gh
		return o
	}
	j.Conclusion, j.Omitted = conclusion, omitted
	if j.Escalation != nil && !escalated {
		j.Escalation.Unneeded = true
	}
	if escalated {
		var added Result
		err := extra.err
		if err == nil {
			added, err = ParseResult(extra.text)
		}
		if err != nil {
			j.Escalation.Error = err.Error()
		} else {
			var dropped int
			added, dropped = j.anchor(added, changed)
			if j.ContentOnly {
				j.Omitted += dropped
			}
			result, j.Escalation.Added = Merge(first, added)
			if j.ContentOnly && dropped > 0 {
				result.Summary += "\n\n" + added.Summary
			}
			j.Conclusion = result.conclusion(j.FailOn)
		}
	}
	j.Result = &result
	if j.ContentOnly && j.Omitted == 0 && len(result.Findings) < maxPublished && (!triggered || escalated && j.Escalation.Error == "") {
		j.ResultDigest = hash(j.Result)
	}
	return r.s.complete(ctx, gh, j)
}

func (s *Service) complete(ctx context.Context, gh *githubSession, j *Job) outcome {
	status, message, err := s.publish(ctx, gh, j)
	if err != nil {
		return failed(gh, incomplete)
	}
	if status != store.ReviewSucceeded {
		return outcome{status: status, message: message, gh: gh, rejected: status == store.ReviewFailed}
	}
	j.Status, j.Completed, j.Phase, j.Error = store.ReviewSucceeded, time.Now().Unix(), "completed", ""
	s.attest(j)
	if err := s.update(ctx, j); err != nil {
		// Published but not saved: recovery confirms it from the check.
		j.Attestation = nil
		j.Status = store.ReviewUnknown
		return outcome{status: store.ReviewUnknown, message: incomplete, gh: gh}
	}
	return outcome{status: store.ReviewSucceeded, gh: gh}
}

// watch polls live PR state during long reviews, including missed close and
// draft events, and stops the review once the PR moves on. The returned
// function stops polling and waits for it.
func (r *reviewRun) watch() func() {
	pollCtx, stop := context.WithCancel(r.ctx)
	done := make(chan struct{})
	go func(snapshot Job) {
		defer close(done)
		for sleep(pollCtx, 10*time.Second) == nil {
			current, err := r.gh.current(pollCtx, snapshot)
			if err == nil && !current {
				r.s.mu.Lock()
				if a, ok := r.s.active[snapshot.ID]; ok && a.cancel != nil {
					a.cancel()
				}
				r.s.mu.Unlock()
				return
			}
		}
	}(*r.j)
	return sync.OnceFunc(func() { stop(); <-done })
}

// onThread records a reviewer's thread as soon as Amp names it.
func (r *reviewRun) onThread(second bool) func(string) error {
	return func(id string) error {
		if !ValidThreadID(id) {
			return errors.New("invalid Amp thread ID")
		}
		r.mu.Lock()
		j := r.j
		if !slices.ContainsFunc(j.Threads, func(t Thread) bool { return t.ID == id }) {
			j.Threads = append(j.Threads, Thread{ID: id})
		}
		phase := "reviewing"
		if second {
			phase = j.Phase
			if !slices.Contains(j.Escalation.Threads, id) {
				j.Escalation.Threads = append(j.Escalation.Threads, id)
			}
		}
		// Persist the thread even if a simultaneous cancellation revokes work.
		saveCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := r.s.update(saveCtx, j)
		cancel()
		if err == nil {
			err = r.s.checkpoint(r.ctx, j, phase)
		}
		checkID := j.CheckID
		r.mu.Unlock()
		// A slow GitHub link must not delay the other reviewer's source grant.
		if err == nil && !second {
			_ = r.gh.link(r.ctx, checkID, id)
		}
		return err
	}
}

// onUsage adds what Amp reported; finish saves it with the outcome.
func (r *reviewRun) onUsage(id string, u StreamUsage) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.j.Threads {
		if t := &r.j.Threads[i]; t.ID == id {
			if t.Stream == nil || u.Model != "" || u.ModelMismatch {
				t.Stream = &u
				return
			}
			t.Stream.InputTokens += u.InputTokens
			t.Stream.OutputTokens += u.OutputTokens
			t.Stream.Turns += u.Turns
		}
	}
}

// answer is a reviewer's final text, or why it has none.
type answer struct {
	text string
	err  error
}

// secondReviewer runs the escalation reviewer in its own goroutine. An early
// start holds its own host slot, released when it finishes.
type secondReviewer struct {
	cancel context.CancelFunc
	done   chan answer
	result *answer
}

// startSecond needs j.Escalation set and no concurrent writer to j.
func (r *reviewRun) startSecond(slot bool) *secondReviewer {
	// Stop the second reviewer early enough to publish the first review,
	// and within its own limit so it cannot hold the check open for long.
	deadline, _ := EscalationDeadline(r.ctx)
	ctx, cancel := context.WithDeadline(r.ctx, deadline)
	sr := &secondReviewer{cancel: cancel, done: make(chan answer, 1)}
	go func(snapshot Job) {
		var thread string
		record := r.onThread(true)
		runner := r.s.executor(r.a.AmpKey, snapshot)
		text, err := runner.Execute(ctx, r.a.AmpKey, EscalationMode, snapshot, func(id string) error { thread = id; return record(id) }, r.onUsage)
		// Stopping the CLI leaves the remote thread running; archiving
		// stops it now rather than after the first review publishes.
		// Cleanup still archives it if this fails.
		if errors.Is(ctx.Err(), context.DeadlineExceeded) && r.ctx.Err() == nil && thread != "" {
			archiveCtx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), 30*time.Second)
			if runner.Archive(archiveCtx, r.a.AmpKey, thread) == nil {
				r.mu.Lock()
				for i := range r.j.Threads {
					if r.j.Threads[i].ID == thread {
						r.j.Threads[i].Archived = true
					}
				}
				r.mu.Unlock()
			}
			cancel()
		}
		if slot {
			r.s.slots.Release(1)
		}
		sr.done <- answer{text, err}
	}(*r.j)
	return sr
}

// wait returns the second reviewer's answer once it has stopped.
func (sr *secondReviewer) wait() answer {
	if sr.result == nil {
		a := <-sr.done
		sr.result = &a
		sr.cancel()
	}
	return *sr.result
}

// finish records an attempt's outcome. A stop or the job's deadline decides
// a review; a shutdown does not, so interrupted work is left unknown for
// recovery. Any check still open is closed as failed or cancelled first.
func (s *Service) finish(ctx context.Context, a App, j *Job, stop *atomic.Bool, o outcome) error {
	// Opening a session and closing the check share one budget, counted from
	// the attempt's end, so waiting for the lock spends it.
	finishCtx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	// From here a stop cannot change the outcome, so Cancel must not report
	// one: it tells the owner the review is finishing instead.
	s.mu.Lock()
	stopped := stop.Load()
	// The entry stays until the run ends, so the account's slot and pull
	// request stay claimed while the CLI is reaped.
	if r, ok := s.active[j.ID]; ok {
		r.cancel = nil
		s.active[j.ID] = r
	}
	s.mu.Unlock()
	if o.status == store.ReviewSucceeded {
		return nil
	}
	status, message, gh := o.status, o.message, o.gh
	if ctx.Err() != nil {
		// Only an explicit stop and this job's deadline decide the review.
		// Anything else ended the worker: a deploy cancels it, and a failure
		// elsewhere in Run cancels it with that error as the cause.
		shutdown := !stopped && !errors.Is(context.Cause(ctx), errTimedOut)
		// A timeout may still publish a saved first review; nothing else
		// that a stop or timeout ended may publish later.
		keepFirst := j.Phase == "escalating" && j.Result != nil && !stopped
		if status != store.ReviewUnknown {
			status, message = store.ReviewCancelled, "Review cancelled, superseded, timed out or configuration changed."
			// A shutdown, such as a deploy, decides nothing about the review:
			// recovery requeues undispatched work and publishes a review once
			// its threads stop. Unless explicitly stopped, likewise keep a
			// saved first review recoverable.
			// A check whose creation failed definitely stays closed.
			if shutdown && (j.Phase != "creating_check" || j.CheckID != 0) {
				status, message = store.ReviewUnknown, "Quince restarted during the review. Recovery finishes the review once its threads stop."
			} else if keepFirst {
				status, message = store.ReviewUnknown, "Review interrupted. Recovery finishes the review once its threads stop."
			}
		} else if !shutdown && !keepFirst {
			message = "Stopped or timed out while Amp was running; recovery stops its thread and closes the check."
		}
		j.Stopped = !shutdown && !keepFirst
	}
	// If publishing might have succeeded, do not overwrite it or replay
	// annotations. Leave a visible unknown outcome for recovery/operator.
	// A requeued attempt already has a check, which it must close even if
	// it ended before opening its own GitHub session.
	if status != store.ReviewUnknown && j.CheckID != 0 && !o.rejected && gh == nil {
		var err error
		if gh, err = s.github.session(finishCtx, a, j.Repository); err != nil && !errors.Is(err, errGitHubRejected) {
			status, message = store.ReviewUnknown, "Could not reach GitHub to close the review's check; recovery closes it."
		}
	}
	// Configuration may have been revoked: close the check anyway.
	if status != store.ReviewUnknown && j.CheckID != 0 && !o.rejected && gh != nil {
		var err error
		if status, message, err = s.closeCheck(finishCtx, gh, j, status, message, false); err != nil {
			return err
		}
	}
	j.Status, j.Error, j.Completed = status, message, time.Now().Unix()
	if status == store.ReviewQueued {
		// Wait two minutes after the first outage and four after the second.
		j.RetryAt = j.Completed + int64(j.Attempts)*120
		j.Completed = 0
	}
	if status == store.ReviewUnapproved {
		j.Completed, j.Started, j.Attempted = 0, 0, 0
		j.Attempts--
	}
	// A failed write leaves the last durable checkpoint for restart recovery.
	// The claim lock orders an unknown outcome before or after a claim's
	// unknown-outcome check, so no review starts after it is durable. The
	// write gets its own budget: closing the check may have used finishCtx's.
	s.mu.Lock()
	defer s.mu.Unlock()
	// A configuration save may have revoked this job during preflight.
	if j.Status == store.ReviewUnapproved || j.Status == store.ReviewQueued {
		if _, ok := s.authorized(*j); !ok {
			j.Status, j.Completed, j.Error = store.ReviewCancelled, time.Now().Unix(), "Review configuration changed or authorization revoked"
		}
	}
	saveCtx, cancelSave := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancelSave()
	return s.update(saveCtx, j)
}
