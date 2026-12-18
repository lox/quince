package reviews

import (
	"cmp"
	"context"
	"fmt"
	"time"

	"ampcode.com/lox/quince/internal/store"
)

// Thresholds past which this account's queue counts as stuck. Health reads
// local review state only; it never asks GitHub whether a check closed.
const (
	pausedAfter   = 20 * time.Minute // a queued review waiting behind an unknown outcome
	waitingAfter  = 45 * time.Minute // the oldest queued review
	overdueAfter  = 15 * time.Minute // a running review past its own timeout
	failureWindow = time.Hour
	failureLimit  = 3
	// failureLookback bounds the failures read by creation time. It covers an
	// hour, a two-hour review timeout and a queue paused for most of a day;
	// only failed reviews in it are decrypted.
	failureLookback = 24 * time.Hour
)

// Health describes what keeps this account's reviews from moving, or nothing
// when they move. The words are public: counts and ages, never repositories.
func (s *Service) Health(ctx context.Context, now time.Time) ([]string, error) {
	var problems []string
	oldest, err := s.decodeAll(s.store.QueuedReviews(ctx, 1))
	if err != nil {
		return nil, err
	}
	unknown, err := s.list(ctx, store.ReviewUnknown, 100)
	if err != nil {
		return nil, err
	}
	// Any unknown outcome pauses the queue, so the pause began when the
	// earliest one still unresolved opened its pause (at the restart, for a
	// review a crash left unknown).
	var pausedSince time.Time
	for _, j := range unknown {
		if n := len(j.Pauses); n > 0 && j.Pauses[n-1].End == 0 {
			if start := time.Unix(0, j.Pauses[n-1].Start); pausedSince.IsZero() || start.Before(pausedSince) {
				pausedSince = start
			}
		}
	}
	if len(oldest) > 0 {
		wait := oldest[0].Timing(now).Queued
		paused := time.Duration(0)
		if !pausedSince.IsZero() {
			paused = min(wait, now.Sub(pausedSince))
		}
		if paused > pausedAfter {
			problems = append(problems, fmt.Sprintf("queue paused: a review has waited %s behind a review with an unknown outcome", minutes(paused)))
		} else if wait > waitingAfter {
			problems = append(problems, fmt.Sprintf("queue not moving: the oldest queued review has waited %s", minutes(wait)))
		}
	}
	// An unknown outcome left alone leaves its check open even when nothing
	// waits behind it. It began during an attempt that lasts at most its timeout.
	for _, j := range unknown {
		attempted := cmp.Or(j.Attempted, j.Started) // older reviews lack Attempted
		if attempted == 0 {
			continue
		}
		if since := now.Sub(time.Unix(0, attempted)); since > jobTimeout(j)+pausedAfter {
			problems = append(problems, fmt.Sprintf("review outcome unknown: its last attempt began %s ago", minutes(since)))
		}
	}
	running, err := s.list(ctx, store.ReviewRunning, 100)
	if err != nil {
		return nil, err
	}
	for _, j := range running {
		attempted := cmp.Or(j.Attempted, j.Started)
		if attempted == 0 {
			continue
		}
		if over := now.Sub(time.Unix(0, attempted)) - jobTimeout(j); over > overdueAfter {
			problems = append(problems, fmt.Sprintf("review stuck running: %s past its %s timeout", minutes(over), minutes(jobTimeout(j))))
		}
	}
	recent := 0
	// Only failed reviews are read and decrypted.
	failed, err := s.decodeAll(s.store.ReviewsSince(ctx, store.ReviewFailed, now.Add(-failureLookback).UnixNano(), 1000))
	if err != nil {
		return nil, err
	}
	for _, j := range failed {
		if now.Sub(time.Unix(j.Completed, 0)) <= failureWindow {
			recent++
		}
	}
	if recent >= failureLimit {
		problems = append(problems, fmt.Sprintf("reviews failing: %d failed in the last hour", recent))
	}
	return problems, nil
}

func minutes(d time.Duration) string { return fmt.Sprintf("%dm", int(d.Minutes())) }
