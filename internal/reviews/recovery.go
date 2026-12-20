package reviews

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"ampcode.com/lox/quince/internal/store"
)

type checkRun struct {
	ID                 int64
	ExternalID         string `json:"external_id"`
	HeadSHA            string `json:"head_sha"`
	Status, Conclusion string
	App                struct{ ID int64 }
}

// launchSettle lets a create request still in flight when the CLI exited
// reach Amp before recovery lists threads. A variable only so tests can shorten it.
var launchSettle = time.Minute

// Rebuild capacity before any account starts claiming work. Only a known
// first reviewer with no outstanding launch or publication can be adopted.
func (s *Service) resumeReviews(ctx context.Context) error {
	jobs, err := s.list(ctx, store.ReviewUnknown, accountReviews)
	if err != nil {
		return err
	}
	for _, j := range jobs {
		if j.Phase != "reviewing" || j.CheckID == 0 || j.Stopped || firstThread(j) < 0 {
			continue
		}
		if a, ok := s.authorized(j); !ok || hash(a.AmpKey) != j.ExecutionBinding {
			continue
		}
		// An early escalation may have launched before its thread was saved.
		if j.Escalation != nil && len(j.Escalation.Threads) == 0 {
			continue
		}
		n := int64(len(j.Threads))
		if !s.slots.TryAcquire(n) {
			continue // Keep the account blocked until ordinary recovery resolves it.
		}
		j.Status, j.Completed, j.Error = store.ReviewRunning, 0, ""
		if err := s.update(ctx, &j); err != nil {
			s.slots.Release(n)
			return err
		}
		s.active[j.ID] = activeReview{pull: j.pullKey(), remote: n}
	}
	return nil
}

var errAwaitingStop = errors.New("waiting for Amp to confirm archive")

// Poll the original threads, preserving their attempt deadline and check.
// A lost binding or ambiguous GitHub write goes back to ordinary recovery.
func (s *Service) pollRemote(ctx context.Context) error {
	s.mu.Lock()
	var ids []string
	for id, r := range s.active {
		if r.remote > 0 {
			ids = append(ids, id)
		}
	}
	s.mu.Unlock()
	for _, id := range ids {
		j, err := s.get(ctx, id)
		if err != nil {
			return err
		}
		s.mu.Lock()
		a, ok := s.authorized(j)
		s.mu.Unlock()
		deadline := time.Unix(0, max(j.Started, j.Attempted)).Add(jobTimeout(j))
		bound := ok && hash(a.AmpKey) == j.ExecutionBinding
		if bound && j.Status == store.ReviewRunning && !j.Stopped && time.Now().Before(deadline) {
			attempt, cancel := context.WithDeadline(ctx, deadline)
			err := s.recover(attempt, a, a.AmpKey, &j)
			cancel()
			switch {
			case errors.Is(err, errPatchExpired):
				// No GitHub write was attempted after the publishing checkpoint.
				j.Phase, j.Result, j.Conclusion = "reviewing", nil, ""
			case errors.Is(err, context.DeadlineExceeded):
				// A deadline can interrupt a checkpoint. Trust only the durable phase.
				j, err = s.get(ctx, id)
				if err != nil {
					return err
				}
			case err != nil:
				return err
			case j.Status == store.ReviewRunning && j.Phase == "reviewing" && time.Now().Before(deadline):
				continue
			}
		}
		// Cleanup outlives the attempt. Keep the reservation while Amp
		// confirms a successful archive, but not on an unverified stop.
		if bound && j.Status == store.ReviewRunning && j.Phase == "reviewing" {
			if !j.Stopped {
				j.Stopped = true
				if err := s.update(ctx, &j); err != nil {
					return err
				}
			}
			if err := s.recover(ctx, a, a.AmpKey, &j); errors.Is(err, errAwaitingStop) {
				continue
			} else if err != nil {
				return err
			}
		}
		// Order an unknown outcome and slot release against the next claim.
		s.mu.Lock()
		if j.Status == store.ReviewRunning {
			j.Stopped = true
			j.Status, j.Error = store.ReviewUnknown, "Review recovery could not confirm the outcome."
			if err := s.update(ctx, &j); err != nil {
				s.mu.Unlock()
				return err
			}
		}
		if r, ok := s.active[id]; ok {
			delete(s.active, id)
			s.slots.Release(r.remote)
		}
		s.mu.Unlock()
	}
	return nil
}

// firstThread returns the index of the first reviewer's thread, or -1.
func firstThread(j Job) int {
	return slices.IndexFunc(j.Threads, func(t Thread) bool {
		return j.Escalation == nil || !slices.Contains(j.Escalation.Threads, t.ID)
	})
}

// recoverLaunch resolves a launch that ended before the stream named the first
// reviewer's thread, such as a CLI that exited on a bad project, key or
// network. Amp's thread list decides it: threads with the job's titles are
// recorded by reviewer for the usual recovery; no first reviewer, in a listing
// that reaches back past the launch, means no review ran, so the job fails and
// the account resumes.
func (s *Service) recoverLaunch(ctx context.Context, gh *githubSession, key string, j *Job, closed bool) error {
	if j.Completed == 0 {
		// A crash left no end time: start the settling wait from now.
		j.Completed = time.Now().Unix()
		return s.update(ctx, j)
	}
	if time.Since(time.Unix(j.Completed, 0)) < launchSettle {
		return nil
	}
	first, second := launchTitle(*j, ReviewMode), launchTitle(*j, EscalationMode)
	legacy := first + " · second" // Interrupted before the title format changed.
	found, covered, err := s.executor(key).Launched(ctx, key, []string{first, second, legacy}, time.Unix(0, j.Started))
	if err != nil {
		return nil
	}
	added := false
	for _, t := range found {
		if slices.ContainsFunc(j.Threads, func(r Thread) bool { return r.ID == t.ID }) {
			continue
		}
		if t.Title == second || t.Title == legacy {
			// Only an early second reviewer launches before the first is named.
			if j.Escalation == nil {
				j.Escalation = &Escalation{Early: true}
			}
			j.Escalation.Threads = append(j.Escalation.Threads, t.ID)
		}
		j.Threads, added = append(j.Threads, Thread{ID: t.ID}), true
	}
	if firstThread(*j) >= 0 || added || !covered {
		if added {
			return s.update(ctx, j)
		}
		return nil
	}
	status, message := store.ReviewFailed, "Amp did not start this review: no thread was created. Rerun it once the cause is fixed."
	if j.Stopped {
		status, message = store.ReviewCancelled, "Review stopped or timed out before Amp started it."
	}
	if closed {
		j.Status, j.Error, j.Completed = status, message, time.Now().Unix()
		return s.update(ctx, j)
	}
	return s.recoverClose(ctx, gh, j, status, message)
}

const exhausted = "Restart recovery attempts exhausted"

// recoverClose closes an unknown review's check as failed or cancelled and
// records the outcome. It writes nothing to GitHub once the integration is
// paused or reconfigured, and an unconfirmed close stays unknown for a later pass.
func (s *Service) recoverClose(ctx context.Context, gh *githubSession, j *Job, status, message string) error {
	status, message, err := s.closeCheck(ctx, gh, j, status, message, true)
	if errors.Is(err, errUnauthorized) || err == nil && status == store.ReviewUnknown {
		return nil
	}
	if err != nil {
		return err
	}
	j.Status, j.Error, j.Completed = status, message, time.Now().Unix()
	return s.update(ctx, j)
}

// recoverAnswer reads the first reviewer's final answer from its stopped
// thread into j, ready to publish. done means it resolved the job otherwise:
// a thread that ended without valid review JSON fails it. A thread export
// that cannot be read leaves j for a later pass.
func (s *Service) recoverAnswer(ctx context.Context, gh *githubSession, key string, j *Job) (bool, error) {
	first := firstThread(*j)
	if first < 0 {
		return true, nil
	}
	text, err := s.executor(key).Answer(ctx, key, j.Threads[first].ID)
	if errors.Is(err, errReviewSource) {
		return true, s.recoverClose(ctx, gh, j, store.ReviewFailed, err.Error())
	}
	if err != nil {
		return true, nil
	}
	result, err := ParseResult(text)
	if err != nil {
		return true, s.recoverClose(ctx, gh, j, store.ReviewFailed, "The review was interrupted, and its thread ended without a valid review. Rerun it.")
	}
	changed, err := gh.changed(ctx, j)
	if err != nil {
		return true, nil
	}
	result, j.Omitted = Anchor(result, changed)
	result = result.Single()
	j.Conclusion = result.conclusion(j.FailOn)
	j.Result = &result
	return false, nil
}

// Recovery reads external state; it never blindly replays a check creation,
// annotation append or Amp launch. Only pre-dispatch checkpoints requeue.
func (s *Service) recover(ctx context.Context, a App, key string, j *Job) error {
	s.mu.Lock()
	_, authorized := s.authorized(*j)
	s.mu.Unlock()
	if !authorized {
		return nil
	}
	// Workers before c250259 stored a requeued attempt that already had a
	// check as preflight; recover it as the check phase it really is.
	if j.Phase == "preflight" && j.CheckID != 0 {
		j.Phase = "creating_check"
	}
	if j.Phase == "preflight" {
		j.Status, j.Error, j.Completed = store.ReviewQueued, "", 0
		if j.Attempts >= 3 {
			j.Status, j.Error, j.Completed = store.ReviewFailed, exhausted, time.Now().Unix()
		}
		return s.update(ctx, j)
	}
	gh, err := s.github.session(ctx, a, j.Repository)
	if err != nil {
		return nil
	}
	if j.Phase == "creating_check" {
		for page := 1; j.CheckID == 0 && page <= 10; page++ {
			var response struct {
				Checks []checkRun `json:"check_runs"`
			}
			if gh.request(ctx, "GET", fmt.Sprintf("/commits/%s/check-runs?filter=all&per_page=100&page=%d", j.HeadSHA, page), nil, &response) != nil {
				return nil
			}
			for _, check := range response.Checks {
				if check.ExternalID == j.ID && check.App.ID == a.AppID && check.HeadSHA == j.HeadSHA {
					j.CheckID = check.ID
					break
				}
			}
			if len(response.Checks) < 100 {
				break
			}
		}
		if j.CheckID != 0 && !j.Stopped && j.Attempts < 3 { // No Amp dispatch occurred before this checkpoint.
			j.Status, j.Error, j.Completed = store.ReviewQueued, "", 0
			return s.update(ctx, j)
		}
	}
	// Out of attempts before anything was dispatched: close the known check
	// rather than leave the account paused on it.
	if j.Phase == "creating_check" && j.CheckID != 0 && !j.Stopped {
		return s.recoverClose(ctx, gh, j, store.ReviewFailed, exhausted)
	}
	if j.CheckID == 0 {
		return nil
	}
	check, err := gh.check(ctx, a, *j)
	if err != nil {
		return nil
	}
	if check.Status == "completed" && j.Status == store.ReviewRunning {
		// Someone closed the check while the reviewer was detached. Never
		// publish over it or hold a running slot indefinitely.
		s.mu.Lock()
		defer s.mu.Unlock()
		j.Status, j.Stopped, j.Error = store.ReviewUnknown, true, "Check already closed; confirm remote execution stopped."
		return s.update(ctx, j)
	}
	if j.Phase == "starting_thread" && firstThread(*j) < 0 {
		return s.recoverLaunch(ctx, gh, key, j, check.Status == "completed")
	}
	if check.Status != "completed" {
		// A PR merged or closed mid-review leaves an ambiguous execution
		// that would otherwise pause the account. Once the PR can no longer
		// use this review and Amp shows every thread stopped, nothing can
		// still spend credits or publish; close the check as cancelled.
		// A restart during escalation already saved the first review; once
		// every thread has stopped, publish it alone. Any other restart, such
		// as a deploy, leaves the review running remotely: once its threads
		// stop, publish the first reviewer's answer. An owner stop or timeout
		// publishes nothing: stop its threads and close the check, including
		// a check whose creation the stop left unknown.
		dispatched := j.Phase == "starting_thread" || j.Phase == "reviewing" || j.Phase == "escalating"
		if dispatched && len(j.Threads) == 0 || !dispatched && !(j.Stopped && j.Phase == "creating_check") {
			return nil
		}
		current, err := gh.current(ctx, *j)
		if err != nil {
			return nil
		}
		publish := current && !j.Stopped && j.Phase == "escalating" && j.Result != nil
		answer := current && !j.Stopped && !publish
		// The CLI detaches on SIGTERM, leaving the remote thread working.
		// Archiving it stops its executor: do so once the review cannot be
		// published, or when an answer is still pending past the attempt's
		// job timeout.
		expired := time.Since(time.Unix(0, max(j.Started, j.Attempted))) > time.Duration(j.TimeoutMinutes)*time.Minute
		running, archived, confirmed := false, false, true
		for i := range j.Threads {
			t := &j.Threads[i]
			stopped, err := s.executor(key).Stopped(ctx, key, t.ID)
			if err == nil && !stopped && !t.Archived && (!answer || expired) && s.executor(key).Archive(ctx, key, t.ID) == nil {
				t.Archived, archived = true, true
			}
			running = running || err != nil || !stopped
			confirmed = confirmed && err == nil && (stopped || t.Archived)
		}
		if archived {
			if err := s.update(ctx, j); err != nil {
				return err
			}
		}
		if running { // Confirm on a later pass that the threads stopped.
			// Only a fresh acknowledgement buys one confirmation pass.
			if j.Status == store.ReviewRunning && j.Stopped && archived && confirmed {
				return errAwaitingStop
			}
			return nil
		}
		if answer {
			if done, err := s.recoverAnswer(ctx, gh, key, j); done || err != nil {
				return err
			}
			publish = true
		}
		if publish {
			// Thread checks can take a while: re-check that the integration is
			// still enabled and the PR still current right before publishing.
			s.mu.Lock()
			_, ok := s.authorized(*j)
			s.mu.Unlock()
			if !ok {
				return nil
			}
			if current, err = gh.current(ctx, *j); err != nil {
				return nil
			}
			publish = current
		}
		if publish {
			// Checkpoint first: an ambiguous publication is confirmed by the
			// publishing branch below on a later pass, never resent.
			if j.Escalation != nil {
				j.Escalation.Error = "Gateway restarted during the review; published the first review alone."
			}
			status, message, err := s.publish(ctx, gh, j)
			if errors.Is(err, errUnauthorized) || err == nil && status == store.ReviewUnknown {
				return nil // Paused, reconfigured or unconfirmed: a later pass decides.
			}
			if err != nil {
				return err
			}
			if status == store.ReviewSucceeded {
				j.Phase = "completed"
			}
			j.Status, j.Error, j.Completed = status, message, time.Now().Unix()
			return s.update(ctx, j)
		}
		message := "PR closed, draft or superseded during review; Amp thread confirmed stopped."
		if j.Stopped {
			message = "Review stopped or timed out; Amp thread confirmed stopped."
		}
		return s.recoverClose(ctx, gh, j, store.ReviewCancelled, message)
	}
	if (j.Phase == "publishing" || j.Phase == "completed") && j.Result != nil && check.Conclusion == j.Conclusion {
		j.Status, j.Phase, j.Error, j.Completed = store.ReviewSucceeded, "completed", "", time.Now().Unix()
		return s.update(ctx, j)
	}
	if j.Phase == "finishing" && (check.Conclusion == "failure" || check.Conclusion == "cancelled") {
		j.Status = store.ReviewFailed
		if check.Conclusion == "cancelled" {
			j.Status = store.ReviewCancelled
		}
		j.Completed = time.Now().Unix()
		return s.update(ctx, j)
	}
	return nil
}
