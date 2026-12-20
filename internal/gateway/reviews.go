package gateway

import (
	"crypto/rand"
	_ "embed"
	"encoding/json"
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
	"repositoryRules":  func(v any) bool { _, ok := v.(reviews.Repository); return ok },
	"severities":       func() []string { return []string{"critical", "high", "medium", "low"} },
	"reviewTime":       func(nanos int64) string { return time.Unix(0, nanos).UTC().Format(time.RFC3339) },
	"reviewDate":       func(nanos int64) string { return time.Unix(0, nanos).UTC().Format("02 Jan · 15:04 UTC") },
	"reviewStats":      reviewStats,
	"reviewEscalation": reviewEscalation,
	"reviewSeen":       func(unix int64) string { return time.Unix(unix, 0).UTC().Format("02 Jan · 15:04 UTC") },
	"reviewUsage":      reviewUsage,
	"reviewEstimate": func(cost *float64) string {
		if cost == nil {
			return "not reported"
		}
		return fmt.Sprintf("$%.4f", *cost)
	},
}

// reviewEscalation describes the second reviewer's outcome, so a failing
// escalation, such as a missing plugin mode, is visible in history.
func reviewEscalation(e *reviews.Escalation) *struct {
	Short, Text string
	Failed      bool
} {
	if e == nil {
		return nil
	}
	v := &struct {
		Short, Text string
		Failed      bool
	}{}
	started := "Second reviewer"
	if e.Early {
		started = "Second reviewer, started early on a large diff,"
	}
	switch {
	case e.Unneeded:
		v.Short, v.Text = "2nd review not needed", started+" was stopped: the first review had fewer than two high or critical findings."
	case e.Error != "":
		v.Short, v.Text, v.Failed = "2nd review failed", started+" failed; the first review was published alone: "+e.Error, true
	default:
		v.Short, v.Text = fmt.Sprintf("+%d from 2nd review", e.Added), fmt.Sprintf("%s added %d finding(s) the first review did not report.", started, e.Added)
	}
	return v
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
	} else if j.Status == "failed" {
		v.Outcome = "Review failed"
	}
	end := time.Unix(j.Completed, 0)
	if j.Status == "running" || j.Status == "queued" {
		end = time.Now()
	}
	if j.Created > 0 && (j.Completed > 0 || j.Status == "running" || j.Status == "queued") {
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

func (g *Gateway) registerReviews(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", g.reviewsPage)
	mux.HandleFunc("GET /dashboard", g.reviewsPage)
	mux.HandleFunc("GET /integrations/reviews", func(w http.ResponseWriter, r *http.Request) {
		target := url.URL{Path: "/", RawQuery: r.URL.RawQuery}
		http.Redirect(w, r, target.String(), http.StatusPermanentRedirect)
	})
	mux.HandleFunc("POST /integrations/reviews", g.saveReviews)
	mux.HandleFunc("GET /integrations/reviews/{id}/repositories", g.reviewInstallationRepositories)
	mux.HandleFunc("GET /integrations/reviews/{id}/installations", g.reviewInstallations)
	mux.HandleFunc("POST /integrations/reviews/{id}/pending/{action}", g.reviewPending)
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
			message = "Could not accept these findings. The pull request may have a newer commit; refresh to see its state."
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
			g.renderReviews(w, r, message, nil, nil)
			return
		}
		destination := "/"
		if repo, pr := r.URL.Query().Get("repo"), r.URL.Query().Get("pr"); repo != "" && pr != "" {
			// Presentation only: actions still use the stored job and its authorization.
			// Do not retain a status filter that would hide the new attempt.
			destination += "?" + url.Values{"repo": {repo}, "pr": {pr}}.Encode() + "#review-history"
		}
		http.Redirect(w, r, destination, http.StatusSeeOther)
	})
}

func (g *Gateway) reviewInstallations(w http.ResponseWriter, r *http.Request) {
	if g.Reviews == nil || g.cfg.Demo {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	found, err := g.Reviews.DiscoverInstallations(r.Context(), r.PathValue("id"))
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string][]reviews.DiscoveredInstallation{"installations": found})
}

// reviewInstallationRepositories feeds the "Add from GitHub" picker. It only
// lists names; adding a row still needs an explicit save that verifies it.
func (g *Gateway) reviewInstallationRepositories(w http.ResponseWriter, r *http.Request) {
	if g.Reviews == nil {
		http.Error(w, "Reviews unavailable", 503)
		return
	}
	id := r.PathValue("id")
	var names []string
	var err error
	if g.cfg.Demo {
		// The demo never calls GitHub: offer fixed fake names per installation.
		in, ok := g.Reviews.Configuration().Integrations[id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		for _, i := range in.Installations {
			for _, repo := range i.Repositories {
				names = append(names, repo.Name)
			}
			for _, name := range []string{"fly-mcp", "gh-review-bot", "pinned-models", "website"} {
				names = append(names, i.Owner+"/"+name)
			}
		}
		slices.Sort(names)
		names = slices.Compact(names)
	} else {
		names, err = g.Reviews.InstallationRepositories(r.Context(), id)
	}
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string][]string{"repositories": names})
}

// reviewPending approves or ignores a repository awaiting approval. Approval
// saves an enabled row through the normal verified save.
func (g *Gateway) reviewPending(w http.ResponseWriter, r *http.Request) {
	if g.Reviews == nil {
		http.Error(w, "Reviews unavailable", 503)
		return
	}
	if parseForm(w, r, 4096) != nil {
		http.Error(w, "Invalid form", 400)
		return
	}
	id, repo := r.PathValue("id"), r.PostForm.Get("repository")
	var err error
	switch r.PathValue("action") {
	case "approve":
		if !g.cfg.Demo {
			http.Error(w, "Choose an account in Repositories before enabling reviews.", http.StatusConflict)
			return
		}
		err = g.Reviews.ApprovePending(r.Context(), id, repo, r.PostForm.Get("project"), g.cfg.Demo)
	case "ignore":
		err = g.Reviews.IgnorePending(r.Context(), id, repo)
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		r.URL.RawQuery = url.Values{"app": {id}}.Encode()
		g.renderReviews(w, r, err.Error(), nil, nil)
		return
	}
	http.Redirect(w, r, "/?"+url.Values{"saved": {"1"}, "app": {id}}.Encode(), http.StatusSeeOther)
}

func (g *Gateway) reviewsPage(w http.ResponseWriter, r *http.Request) {
	g.renderReviews(w, r, "", nil, nil)
}

type reviewInstallationView struct {
	Index string
	reviews.Installation
}

type reviewRepositoryView struct {
	Index string
	reviews.Repository
}

// Overrides summarises a row's non-default settings for its compact chip.
func (r reviewRepositoryView) Overrides() string {
	var parts []string
	if r.FailOn != "" {
		parts = append(parts, "fail on "+r.FailOn)
	}
	if r.Visibility != "" {
		parts = append(parts, r.Visibility)
	}
	if r.TimeoutMinutes != 0 {
		parts = append(parts, strconv.Itoa(r.TimeoutMinutes)+" min")
	}
	if len(parts) == 0 {
		return "Defaults"
	}
	return strings.Join(parts, " · ")
}

// renderReviews shows one repository list across installations. A rejected
// form passes its submitted rows, including any that matched no installation.
func (g *Gateway) renderReviews(w http.ResponseWriter, r *http.Request, message string, values *reviews.Integration, rows []reviews.Repository) {
	if g.Reviews == nil {
		http.Error(w, "Reviews unavailable", 503)
		return
	}
	config, revision := g.Reviews.Snapshot()
	selected := reviews.Integration{Settings: reviews.Settings{FailOn: "high", Visibility: "private", TimeoutMinutes: 30}}
	if a, ok := config.Integrations[r.URL.Query().Get("app")]; ok {
		selected = a
	}
	if values != nil {
		// A concurrent save during GitHub verification invalidates the submitted
		// rows. Never give those rows a fresh revision for a retry.
		if !g.cfg.Demo && r.PostForm.Get("revision") != revision {
			http.Error(w, "Configuration changed. Reload before editing.", http.StatusConflict)
			return
		}
		selected = *values
		selected.PrivateKey, selected.WebhookSecret = "", ""
	}
	_, existing := config.Integrations[selected.ID]
	editing := existing || values != nil || r.URL.Query().Get("new") == "1"
	var installations []reviewInstallationView
	for n, i := range selected.Installations {
		installations = append(installations, reviewInstallationView{Index: strconv.Itoa(n), Installation: i})
		if values == nil {
			for _, repo := range i.Repositories {
				repo.ExecutionCredential = repo.Account(i)
				rows = append(rows, repo)
			}
		}
	}
	if values == nil {
		slices.SortFunc(rows, func(a, b reviews.Repository) int { return strings.Compare(a.Name, b.Name) })
	}
	var repositories []reviewRepositoryView
	enabled := 0
	for n, repo := range rows {
		repositories = append(repositories, reviewRepositoryView{Index: strconv.Itoa(n), Repository: repo})
		if repo.Enabled {
			enabled++
		}
	}
	pendingCounts := map[string]int{}
	for id := range config.Integrations {
		pendingCounts[id] = len(g.Reviews.Pending(id))
	}
	credentials := map[string]bool{}
	for id := range config.Credentials {
		credentials[id] = true
	}
	if values != nil {
		for _, id := range r.PostForm["credential_name"] {
			if _, exists := credentials[id]; !exists {
				credentials[id] = false
			}
		}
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
	var usage []reviews.DailyUsage
	if !editing {
		usage, err = g.Reviews.UsageSummary(r.Context(), time.Now())
		if err != nil {
			http.Error(w, "Review usage unavailable", 503)
			return
		}
	}
	if message != "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
	}
	g.render(w, r, map[string]any{"Section": "integrations", "ReviewsPage": true, "ReviewApps": config.Integrations, "ReviewApp": selected, "ReviewExisting": existing, "ReviewEditing": editing,
		"Revision": revision, "ReviewInstallations": installations, "ReviewRepositories": repositories, "ReviewEnabledRepositories": enabled, "ReviewCredentials": credentials,
		"ReviewInstallationTemplate": reviewInstallationView{Index: "__i__"}, "ReviewRepositoryTemplate": reviewRepositoryView{Index: "__r__", Repository: reviews.Repository{Name: "__name__"}},
		"ReviewPending": g.Reviews.Pending(selected.ID), "ReviewUnsaved": values != nil, "ReviewPendingCounts": pendingCounts,
		"ReviewJobs": jobs, "ReviewFilter": filter, "ReviewRefresh": template.URL(refreshURL), "ReviewFilterRepositories": filterRepositories, "ReviewStatuses": store.ReviewStatuses, "ReviewUsage": usage, "ReviewWebhook": strings.TrimRight(g.cfg.BaseURL, "/") + "/webhooks/reviews/" + g.Reviews.Route() + "/", "Error": message, "Saved": r.URL.Query().Get("saved") == "1", "ReviewDemo": g.cfg.Demo})
}

func (g *Gateway) saveReviews(w http.ResponseWriter, r *http.Request) {
	if g.Reviews == nil {
		http.Error(w, "Reviews unavailable", 503)
		return
	}
	if parseForm(w, r, 128<<10) != nil {
		http.Error(w, "Invalid form", 400)
		return
	}
	f := r.PostForm
	a := reviews.Integration{ID: strings.TrimSpace(f.Get("id")), PrivateKey: f.Get("private_key"), WebhookSecret: f.Get("webhook_secret"), Enabled: f.Get("enabled") == "on", Settings: reviews.Settings{FailOn: f.Get("fail_on"), Visibility: f.Get("visibility")}}
	a.AppID, _ = strconv.ParseInt(f.Get("app_id"), 10, 64)
	a.TimeoutMinutes, _ = strconv.Atoi(f.Get("timeout"))
	if len(f["installation"]) > 20 || len(f["credential_name"]) > 20 || len(f["credential_name"]) != len(f["credential_key"]) {
		http.Error(w, "Invalid configuration size", 400)
		return
	}
	credentials := map[string]string{}
	config, revision := g.Reviews.Snapshot()
	if f.Get("revision") != revision && !g.cfg.Demo {
		http.Error(w, "Configuration changed. Reload before editing.", http.StatusConflict)
		return
	}
	saved := config.Credentials
	for n, id := range f["credential_name"] {
		if _, exists := saved[id]; !exists && (strings.HasPrefix(id, "sgamp_") || strings.HasPrefix(id, "amp_pat_")) {
			http.Error(w, "Use a credential name separate from your key", 400)
			return
		}
		if _, duplicate := credentials[id]; duplicate {
			http.Error(w, "Duplicate credential name", 400)
			return
		}
		credentials[id] = f["credential_key"][n]
	}
	installations := map[string]int{}
	for _, token := range f["installation"] {
		prefix := "i." + token
		i := reviews.Installation{Owner: f.Get(prefix + ".owner"), ExecutionCredential: f.Get(prefix + ".credential")}
		i.ID, _ = strconv.ParseInt(f.Get(prefix+".id"), 10, 64)
		installations[strings.ToLower(strings.TrimSpace(i.Owner))] = len(a.Installations)
		a.Installations = append(a.Installations, i)
	}
	if len(f["repository"]) > 20*100 {
		http.Error(w, "Too many repositories", 400)
		return
	}
	var rows []reviews.Repository
	for _, row := range f["repository"] {
		p := "r." + row
		repo := reviews.Repository{Name: f.Get(p + ".name"), ExecutionCredential: f.Get(p + ".credential"), Project: f.Get(p + ".project"), Enabled: f.Get(p+".enabled") == "on",
			Settings: reviews.Settings{FailOn: f.Get(p + ".fail_on"), Visibility: f.Get(p + ".visibility")}}
		if raw := f.Get(p + ".timeout"); raw != "" {
			var err error
			repo.TimeoutMinutes, err = strconv.Atoi(raw)
			if err != nil || repo.TimeoutMinutes == 0 {
				repo.TimeoutMinutes = -1
			}
		}
		rows = append(rows, repo)
	}
	// The owner/ prefix assigns each row to its installation. Owners must be
	// distinct so the assignment is unambiguous; unmatched rows are never dropped.
	if len(installations) != len(a.Installations) {
		g.renderReviews(w, r, "each installation needs a distinct GitHub owner", &a, rows)
		return
	}
	for _, repo := range rows {
		owner, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(repo.Name)), "/")
		n, ok := installations[owner]
		if !ok {
			g.renderReviews(w, r, fmt.Sprintf("no installation for GitHub owner %q (repository %s); add the installation or remove the repository", owner, repo.Name), &a, rows)
			return
		}
		a.Installations[n].Repositories = append(a.Installations[n].Repositories, repo)
	}
	var err error
	if g.cfg.Demo {
		a.Enabled = false
		err = g.Reviews.SaveDraft(r.Context(), a, credentials)
	} else {
		for _, key := range credentials {
			if key != "" && !reviews.ValidServiceKey(key) {
				g.renderReviews(w, r, "Use a dedicated Amp service account full-access key starting with sgamp_sa_.", &a, rows)
				return
			}
		}
		err = g.Reviews.SaveWorkspace(r.Context(), a, credentials, revision)
	}
	if err != nil {
		g.renderReviews(w, r, err.Error(), &a, rows)
		return
	}
	http.Redirect(w, r, "/?saved=1&app="+a.ID, http.StatusSeeOther)
}
