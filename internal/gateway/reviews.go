package gateway

import (
	"crypto/rand"
	"database/sql"
	_ "embed"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"ampcode.com/lox/quince/internal/browserauth"
	"ampcode.com/lox/quince/internal/reviews"
	"ampcode.com/lox/quince/internal/store"
)

//go:embed reviews.html
var reviewsHTML string

var reviewTemplateFuncs = template.FuncMap{
	"repositoryRules": func(v any) bool { _, ok := v.(reviews.Repository); return ok },
	"severities":      func() []string { return []string{"critical", "high", "medium", "low"} },
	"reviewTime":      func(nanos int64) string { return time.Unix(0, nanos).UTC().Format(time.RFC3339) },
	"reviewDate":      func(nanos int64) string { return time.Unix(0, nanos).UTC().Format("02 Jan · 15:04 UTC") },
	"reviewStats":     reviewStats,
	"publicReview":    publicReview,
	"reviewSeen":      func(unix int64) string { return time.Unix(unix, 0).UTC().Format("02 Jan · 15:04 UTC") },
	"reviewUsage":     reviewUsage,
	"reviewEstimate": func(cost *float64) string {
		if cost == nil {
			return "not reported"
		}
		return fmt.Sprintf("$%.4f", *cost)
	},
}

// A checkpoint may contain a provisional verdict for restart recovery.
// Keep usage visible while the review is still running.
func publicReview(j reviews.Job) reviews.Job {
	if j.Phase == "escalating" {
		j.Phase, j.Result, j.Conclusion, j.Omitted = "reviewing", nil, "", 0
	}
	j.Escalation = nil
	return j
}

// Summaries describe the review outcome separately from successful execution.
// Costs include every attempt; missing usage must never look like a free review.
func reviewStats(j reviews.Job) any {
	v := struct {
		Outcome, Class, Elapsed, Queued, Credits, Estimate string
		Findings                                           []struct {
			Severity string
			Count    int
		}
	}{Outcome: j.Status, Class: j.Status, Elapsed: "—", Credits: "—", Estimate: "—"}
	if j.Status == "succeeded" {
		v.Outcome = "Completed"
		switch j.Conclusion {
		case "success":
			v.Outcome = "Passed"
		case "failure":
			v.Outcome, v.Class = "Blocking issues", "failed"
			if j.Accepted != nil {
				v.Outcome, v.Class = "Accepted", "neutral"
			}
			if j.Accepted != nil && j.Accepted.Pending {
				v.Outcome = "Accepting"
			}
		case "neutral":
			v.Outcome, v.Class = "Advisory issues", "neutral"
		}
	} else if j.Status == store.ReviewUnapproved {
		v.Outcome, v.Class = "Needs approval", "neutral"
	} else if j.Status == "failed" {
		v.Outcome = "Review failed"
	}
	end := time.Unix(j.Completed, 0)
	if j.Status == "running" || j.Status == "queued" {
		end = time.Now()
	}
	// Local timestamps describe submission, not the duration of the review.
	if j.Kind != "local" && j.Created > 0 && (j.Completed > 0 || j.Status == "running" || j.Status == "queued") {
		elapsed := end.Sub(time.Unix(0, j.Created))
		if elapsed >= 0 {
			v.Elapsed = elapsed.Round(time.Second).String()
		}
		// The worker polls every second, so a few seconds is pickup, not a wait.
		if t := j.Timing(end); t.Waited && t.Queued.Round(time.Second) >= 5*time.Second && t.Queued <= elapsed {
			v.Queued = t.Queued.Round(time.Second).String()
		}
	}
	if j.Result != nil {
		for _, severity := range []string{"critical", "high", "medium", "low"} {
			count := 0
			for _, f := range j.Result.Findings {
				if f.Severity == severity {
					count++
				}
			}
			if count > 0 {
				v.Findings = append(v.Findings, struct {
					Severity string
					Count    int
				}{severity, count})
			}
		}
	}
	if j.LocalThread != "" {
		return v // Quince has no usage data for the local review.
	}
	cost := j.Cost()
	credits, estimate, known, estimates := cost.Credits, cost.ProviderEstimate, cost.Known, cost.Estimates
	pending := j.Status == "queued" || j.Status == "running" || slices.ContainsFunc(j.Threads, func(t reviews.Thread) bool { return t.Usage == nil && t.UsageError == "" })
	if len(j.Threads) > 0 || pending {
		v.Credits, v.Estimate = "Unavailable", "Not reported"
		if pending {
			v.Credits, v.Estimate = "Pending", "Pending"
		}
		if known > 0 {
			v.Credits = fmt.Sprintf("$%.4f", credits)
			if pending || known < len(j.Threads) {
				v.Credits += " (partial)"
			}
		}
		if estimates > 0 {
			v.Estimate = fmt.Sprintf("$%.4f", estimate)
			if pending || estimates < len(j.Threads) {
				v.Estimate += " (partial)"
			}
		}
	}
	return v
}

func usageCost(value float64, known, threads int) string {
	if known == 0 {
		return "—"
	}
	text := fmt.Sprintf("$%.4f", value)
	if known < threads {
		text += " (partial)"
	}
	return text
}

// reviewDuration shows a stat as 45s, 12m or 2h5m.
func reviewDuration(d time.Duration) string {
	if d < time.Minute {
		return d.Round(time.Second).String()
	}
	d = d.Round(time.Minute)
	if d < time.Hour {
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", d/time.Hour)
	}
	return fmt.Sprintf("%dh%dm", d/time.Hour, d%time.Hour/time.Minute)
}

// average is sum over n samples, or 0 without any.
func average(sum time.Duration, n int) time.Duration {
	if n == 0 {
		return 0
	}
	return sum / time.Duration(n)
}

// ceilMinute is a time axis's top: whole minutes, never zero.
func ceilMinute(d time.Duration) time.Duration {
	return max(time.Minute, (d+time.Minute-1)/time.Minute*time.Minute)
}

// reviewSegment is one stacked bar part, in chart units of 0 to 100.
type reviewSegment struct {
	Class     string
	Y, Height float64
}

func stack(values []float64, classes []string, scale float64) []reviewSegment {
	var segments []reviewSegment
	y := 0.0
	for i, v := range values {
		if v > 0 {
			h := 100 * v / scale
			segments = append(segments, reviewSegment{Class: classes[i], Y: y, Height: h})
			y += h
		}
	}
	return segments
}

var reviewOutcomes = []string{"review-passed", "review-issues", "review-failed", "review-cancelled", "review-open"}

func reviewUsage(days []reviews.DailyUsage) any {
	type day struct {
		Date, Credits, Estimate, Queued, Running, MaxQueued, Paused          string
		Count, Passed, Issues, Failed, Cancelled, Open, Pauses, X, EstimateX int
		CreditHeight, EstimateHeight, PauseHeight                            float64
		Outcomes, Times                                                      []reviewSegment
		Partial                                                              bool
	}
	v := struct {
		Days                                       []day
		Count, Threads, Known, Estimates, MaxCount int
		Pauses, Waited                             int
		Active                                     bool
		Credits, Estimate, From, To, MaxCost       string
		AvgQueued, AvgRunning, MaxQueued, Paused   string
		MaxTime, MaxPaused                         string
	}{MaxCount: 1}
	credits, estimate, maxCost := 0.0, 0.0, 0.0
	var queued, running, maxQueued, paused, maxTime, maxPaused time.Duration
	ran := 0
	for _, d := range days {
		v.Count += d.Reviews
		v.Threads += d.Threads
		v.Known += d.Known
		v.Estimates += d.Estimates
		v.Pauses += d.Pauses
		v.Waited += d.Waited
		ran += d.Ran
		credits += d.Credits
		estimate += d.ProviderEstimate
		queued += d.Queued
		running += d.Running
		paused += d.Paused
		maxQueued = max(maxQueued, d.MaxQueued)
		maxPaused = max(maxPaused, d.Paused)
		maxTime = max(maxTime, average(d.Queued, d.Waited)+average(d.Running, d.Ran))
		maxCost = max(maxCost, d.Credits, d.ProviderEstimate)
		v.MaxCount = max(v.MaxCount, d.Reviews)
	}
	// Both cost series use the same zero-based USD scale.
	maxCost = max(.01, math.Ceil(maxCost*100)/100)
	v.MaxCost = fmt.Sprintf("$%.2f", maxCost)
	v.Credits = usageCost(credits, v.Known, v.Threads)
	v.Estimate = usageCost(estimate, v.Estimates, v.Threads)
	v.AvgQueued, v.AvgRunning, v.MaxQueued = "—", "—", "—"
	if v.Waited > 0 {
		v.AvgQueued, v.MaxQueued = reviewDuration(average(queued, v.Waited)), reviewDuration(maxQueued)
	}
	if ran > 0 {
		v.AvgRunning = reviewDuration(average(running, ran))
	}
	v.Paused = reviewDuration(paused)
	// A pause from an older review is activity even with no new reviews.
	v.Active = v.Count > 0 || paused > 0
	maxTime, maxPaused = ceilMinute(maxTime), ceilMinute(maxPaused)
	v.MaxTime, v.MaxPaused = reviewDuration(maxTime), reviewDuration(maxPaused)
	for i, d := range days {
		x := day{
			Date: d.Date.Format("02 Jan"), Credits: usageCost(d.Credits, d.Known, d.Threads), Estimate: usageCost(d.ProviderEstimate, d.Estimates, d.Threads),
			Count: d.Reviews, Passed: d.Passed, Issues: d.Issues, Failed: d.Failed, Cancelled: d.Cancelled, Open: d.Open, Pauses: d.Pauses, X: 48 + i*18, EstimateX: 56 + i*18,
			CreditHeight: 100 * d.Credits / maxCost, EstimateHeight: 100 * d.ProviderEstimate / maxCost,
			PauseHeight: 100 * float64(d.Paused) / float64(maxPaused),
			Outcomes:    stack([]float64{float64(d.Passed), float64(d.Issues), float64(d.Failed), float64(d.Cancelled), float64(d.Open)}, reviewOutcomes, float64(v.MaxCount)),
			Queued:      "—", Running: "—", MaxQueued: "—", Paused: "—",
			Partial: i == len(days)-1,
		}
		q, r := average(d.Queued, d.Waited), average(d.Running, d.Ran)
		if d.Waited > 0 {
			x.Queued, x.MaxQueued = reviewDuration(q), reviewDuration(d.MaxQueued)
		}
		if d.Ran > 0 {
			x.Running = reviewDuration(r)
		}
		x.Times = stack([]float64{float64(q), float64(r)}, []string{"review-queued", "review-running"}, float64(maxTime))
		if d.Paused > 0 {
			x.Paused = reviewDuration(d.Paused)
		}
		v.Days = append(v.Days, x)
	}
	if len(days) > 0 {
		v.From, v.To = days[0].Date.Format("02 Jan 2006"), days[len(days)-1].Date.Format("02 Jan 2006")
	}
	return v
}

func (g *Gateway) attestation(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	if g.Reviews == nil {
		http.NotFound(w, r)
		return
	}
	j, err := g.Reviews.Review(r.Context(), r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) || err == nil && j.Attestation == nil {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "Could not read this review.", http.StatusInternalServerError)
		return
	}
	claim, ok := g.Reviews.VerifyAttestation(j)
	if !ok {
		http.Error(w, "Quince could not verify this attestation. Do not rely on it.", http.StatusConflict)
		return
	}
	switch r.URL.Query().Get("download") {
	case "json":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="quince-`+j.ID+`.json"`)
		json.NewEncoder(w).Encode(j.Attestation)
	case "key":
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Content-Disposition", `attachment; filename="quince.pem"`)
		pem.Encode(w, &pem.Block{Type: "PUBLIC KEY", Bytes: g.Reviews.PublicKeyDER()})
	default:
		g.render(w, r, map[string]any{"Start": time.Now(), "Claim": claim, "KeyID": j.Attestation.Signatures[0].KeyID, "Digest": j.AttestationDigest()})
	}
}

func (g *Gateway) registerReviews(mux *http.ServeMux) {
	mux.HandleFunc("GET /integrations/reviews/{id}/attestation", g.attestation)
	mux.HandleFunc("GET /{$}", g.reviewsPage)
	mux.HandleFunc("GET /dashboard", g.reviewsPage)
	mux.HandleFunc("GET /integrations/reviews", func(w http.ResponseWriter, r *http.Request) {
		target := url.URL{Path: "/", RawQuery: r.URL.RawQuery}
		http.Redirect(w, r, target.String(), http.StatusPermanentRedirect)
	})
	mux.HandleFunc("POST /integrations/reviews/{id}/{action}", func(w http.ResponseWriter, r *http.Request) {
		if g.Reviews == nil {
			http.Error(w, "Reviews unavailable", 503)
			return
		}
		if parseForm(w, r, 4096) != nil {
			http.Error(w, "Invalid form", 400)
			return
		}
		var err error
		message := "Review action unavailable. Check its status, approved repository and frozen context; unknown outcomes require acknowledgement."
		switch r.PathValue("action") {
		case "approve":
			err = g.Reviews.Approve(r.Context(), r.PathValue("id"), r.PostForm.Get("head"))
			message = "Could not approve this review. Refresh to check the commit, repository assignment and queue capacity."
		case "cancel":
			err = g.Reviews.Cancel(r.Context(), r.PathValue("id"), r.PostForm.Get("acknowledge") == "on")
			if errors.Is(err, reviews.ErrFinishing) {
				message = "This review is already finishing and can no longer be stopped. Refresh to see its outcome."
			}
		case "close-check":
			err = g.Reviews.CloseCheck(r.Context(), r.PathValue("id"))
			message = "Could not close the GitHub check. It may already be closed or the repository is no longer approved; refresh to see its state."
		case "accept":
			// The name is published on GitHub; sign-in falls back to an email.
			by := browserauth.User(r.Context()).Name
			if by == "Signed in" || strings.Contains(by, "@") {
				by = "the owner"
			}
			err = g.Reviews.Accept(r.Context(), r.PathValue("id"), by, r.PostForm.Get("reason"))
			message = "Could not accept these findings. The reviewed branch may have changed; refresh to see its state."
			if errors.Is(err, reviews.ErrReason) {
				message = fmt.Sprintf("Give a reason of at most %d characters.", reviews.MaxReason)
			}
		case "rerun":
			err = g.Reviews.Rerun(r.Context(), r.PathValue("id"), "browser:"+rand.Text(), r.PostForm.Get("acknowledge") == "on")
		default:
			http.NotFound(w, r)
			return
		}
		if err != nil {
			g.renderReviews(w, r, message)
			return
		}
		destination := "/"
		if repo := r.URL.Query().Get("repo"); repo != "" {
			// Presentation only: actions still use the stored job and its authorization.
			// Do not retain a status filter that would hide the new attempt.
			filter := url.Values{"repo": {repo}}
			if pr := r.URL.Query().Get("pr"); pr != "" {
				filter.Set("pr", pr)
			}
			destination += "?" + filter.Encode() + "#review-history"
		}
		http.Redirect(w, r, destination, http.StatusSeeOther)
	})
}

func (g *Gateway) reviewsPage(w http.ResponseWriter, r *http.Request) {
	g.renderReviews(w, r, "")
}

func (g *Gateway) renderReviews(w http.ResponseWriter, r *http.Request, message string) {
	start := time.Now()
	if g.Reviews == nil {
		http.Error(w, "Reviews unavailable", 503)
		return
	}
	config := g.Reviews.Configuration()
	pending := 0
	for id := range config.Integrations {
		pending += len(g.Reviews.Pending(id))
	}
	// Filter options come from configuration; unknown values are ignored.
	var filterRepositories []string
	for _, in := range config.Integrations {
		for _, i := range in.Installations {
			for _, repo := range i.Repositories {
				if name := strings.ToLower(repo.Name); !slices.Contains(filterRepositories, name) {
					filterRepositories = append(filterRepositories, name)
				}
			}
		}
	}
	slices.Sort(filterRepositories)
	query := r.URL.Query()
	var filter reviews.HistoryFilter
	if repo := strings.ToLower(query.Get("repo")); slices.Contains(filterRepositories, repo) {
		filter.Repository = repo
	}
	if n, err := strconv.Atoi(strings.TrimPrefix(strings.TrimSpace(query.Get("pr")), "#")); err == nil && n > 0 {
		filter.Number = n
	}
	if status := query.Get("status"); slices.Contains(store.ReviewStatuses, status) {
		filter.Status = status
	}
	jobs, err := g.Reviews.History(r.Context(), filter)
	// A deployment can span more than the latest 100 reviews.
	focus := query.Get("review")
	if focus != "" && filter.Repository != "" && filter.Number == 0 && filter.Status == "" && !slices.ContainsFunc(jobs, func(j reviews.Job) bool { return j.ID == focus }) {
		if j, readErr := g.Reviews.Review(r.Context(), focus); readErr == nil && j.Repository == filter.Repository {
			jobs = append(jobs, j)
		}
	}
	// Unfiltered history always shows the review pausing the queue, even when
	// it is older than the latest page.
	if err == nil && filter == (reviews.HistoryFilter{}) {
		var blocker *reviews.Job
		blocker, err = g.Reviews.Blocker(r.Context())
		if blocker != nil && !slices.ContainsFunc(jobs, func(j reviews.Job) bool { return j.ID == blocker.ID }) {
			jobs = append([]reviews.Job{*blocker}, jobs...)
		}
	}
	// Refresh keeps the accepted filters; Clear is the explicit reset.
	refresh := url.Values{}
	for key, value := range map[string]string{"repo": filter.Repository, "status": filter.Status} {
		if value != "" {
			refresh.Set(key, value)
		}
	}
	if filter.Number > 0 {
		refresh.Set("pr", strconv.Itoa(filter.Number))
	}
	refreshURL := "/"
	if len(refresh) > 0 {
		refreshURL += "?" + refresh.Encode()
	}
	if err != nil {
		http.Error(w, "Review history unavailable", 503)
		return
	}
	counts, err := g.Reviews.Counts(r.Context())
	if err != nil {
		http.Error(w, "Review counts unavailable", 503)
		return
	}
	usage, err := g.Reviews.UsageSummary(r.Context(), time.Now())
	if err != nil {
		http.Error(w, "Review usage unavailable", 503)
		return
	}
	if message != "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
	}
	g.render(w, r, map[string]any{
		"ReviewJobs": jobs, "ReviewFocus": focus, "ReviewFilter": filter, "ReviewRefresh": template.URL(refreshURL),
		"Unapproved":               counts[store.ReviewUnapproved],
		"ReviewFilterRepositories": filterRepositories, "ReviewStatuses": store.ReviewStatuses,
		"ReviewUsage": usage, "Pending": pending, "Error": message, "ReviewDemo": g.cfg.Demo, "Start": start,
	})
}
