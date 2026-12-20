package reviews

import (
	"cmp"
	"context"
	"slices"
	"time"

	"ampcode.com/lox/quince/internal/store"
)

// DailyUsage attributes all attempts to the review's UTC creation day.
// Known counts distinguish recorded zero costs from missing usage.
type DailyUsage struct {
	Date                               time.Time
	Reviews, Threads, Known, Estimates int
	Credits, ProviderEstimate          float64
	// Outcomes: Issues are succeeded reviews with blocking or advisory
	// findings; Open is queued, running, unapproved or unknown.
	Passed, Issues, Failed, Cancelled, Open int
	// Queued sums the waits of Waited reviews and Running the review time of
	// Ran ones (see Job.Timing); MaxQueued is the longest wait.
	Waited, Ran                int
	Queued, Running, MaxQueued time.Duration
	// Pauses counts queue pauses that began this day, and Paused how much of
	// this day the queue was paused. Overlapping unknown reviews are one pause.
	Pauses int
	Paused time.Duration
}

// UsageSummary returns today's partial UTC day and the preceding 29 days,
// including records beyond the history list's page limit. Pauses come from
// reviews created in the window and older reviews still unknown; an older
// review's pause that has already ended is not included.
func (s *Service) UsageSummary(ctx context.Context, now time.Time) ([]DailyUsage, error) {
	start := now.UTC().Truncate(24*time.Hour).AddDate(0, 0, -29)
	days := make([]DailyUsage, 30)
	for i := range days {
		days[i].Date = start.AddDate(0, 0, i)
	}
	var pauses []Pause
	err := s.store.VisitReviews(ctx, start.UnixNano(), now.UnixNano(), func(r store.ReviewRecord) error {
		j, err := s.decode(r)
		if err != nil {
			return err
		}
		d := &days[time.Unix(0, r.Created).Sub(start)/(24*time.Hour)]
		d.Reviews++
		d.Threads += len(j.Threads)
		c := j.Cost()
		d.Known += c.Known
		d.Credits += c.Credits
		d.Estimates += c.Estimates
		d.ProviderEstimate += c.ProviderEstimate
		switch {
		case j.Status == store.ReviewSucceeded && j.Conclusion == "success":
			d.Passed++
		case j.Status == store.ReviewSucceeded:
			d.Issues++
		case j.Status == store.ReviewFailed:
			d.Failed++
		case j.Status == store.ReviewCancelled:
			d.Cancelled++
		default:
			d.Open++
		}
		t := j.Timing(now)
		if t.Waited {
			d.Waited++
			d.Queued += t.Queued
			d.MaxQueued = max(d.MaxQueued, t.Queued)
		}
		if t.Ran {
			d.Ran++
			d.Running += t.Running
		}
		pauses = append(pauses, j.Pauses...)
		return nil
	})
	if err != nil {
		return days, err
	}
	unknown, err := s.list(ctx, store.ReviewUnknown, 100)
	for _, j := range unknown {
		if j.Created < start.UnixNano() {
			pauses = append(pauses, j.Pauses...)
		}
	}
	// The queue is paused while any review is unknown: merge overlaps, then
	// split each pause across the UTC days it covers.
	// A write after now was read can add a pause that starts after it.
	pauses = slices.DeleteFunc(pauses, func(p Pause) bool { return p.Start > now.UnixNano() })
	for i := range pauses {
		pauses[i].End = min(cmp.Or(pauses[i].End, now.UnixNano()), now.UnixNano())
	}
	slices.SortFunc(pauses, func(a, b Pause) int { return cmp.Compare(a.Start, b.Start) })
	var merged []Pause
	for _, p := range pauses {
		if n := len(merged); n > 0 && p.Start <= merged[n-1].End {
			merged[n-1].End = max(merged[n-1].End, p.End)
		} else {
			merged = append(merged, p)
		}
	}
	for _, p := range merged {
		from, to := max(p.Start, start.UnixNano()), p.End
		// A pause continuing from before the window adds time, not a pause.
		if p.Start >= start.UnixNano() {
			days[time.Unix(0, p.Start).Sub(start)/(24*time.Hour)].Pauses++
		}
		for i := range days {
			dayStart, dayEnd := days[i].Date.UnixNano(), days[i].Date.Add(24*time.Hour).UnixNano()
			days[i].Paused += time.Duration(max(0, min(to, dayEnd)-max(from, dayStart)))
		}
	}
	return days, err
}
