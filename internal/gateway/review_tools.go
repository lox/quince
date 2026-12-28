package gateway

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"ampcode.com/lox/quince/internal/reviews"
	"ampcode.com/lox/quince/internal/store"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Resolving, accepting, rerunning and cancelling stay in the browser.

type listReviewsInput struct {
	Repository string `json:"repository,omitempty" jsonschema:"exact owner/name; empty matches all"`
	Number     int    `json:"number,omitempty" jsonschema:"exact pull request number; 0 matches all"`
	Status     string `json:"status,omitempty" jsonschema:"queued, running, unapproved, succeeded, failed, cancelled or unknown; empty matches all"`
}

type getReviewInput struct {
	ID string `json:"id" jsonschema:"review ID from list_reviews"`
}

type reviewSummary struct {
	ID          string         `json:"id"`
	Repository  string         `json:"repository"`
	Number      int            `json:"number,omitempty"`
	Kind        string         `json:"kind,omitempty"`
	BaseRef     string         `json:"base_ref,omitempty"`
	HeadRef     string         `json:"head_ref,omitempty"`
	BaseSHA     string         `json:"base_sha,omitempty"`
	HeadSHA     string         `json:"head_sha"`
	ContentOnly bool           `json:"content_only,omitempty"`
	ReusedFrom  string         `json:"reused_from,omitempty"`
	LocalThread string         `json:"local_thread,omitempty"`
	NoChange    bool           `json:"no_change,omitempty"`
	Status      string         `json:"status"`
	Phase       string         `json:"phase,omitempty"`
	Error       string         `json:"error,omitempty"`
	Conclusion  string         `json:"conclusion,omitempty"`
	Accepted    *reviewAccept  `json:"accepted,omitempty"`
	Accepting   *reviewAccept  `json:"accepting,omitempty"`
	Findings    map[string]int `json:"findings,omitempty"`
	Threads     []string       `json:"threads,omitempty"`
	Created     string         `json:"created"`
	Started     string         `json:"started,omitempty"`
	Completed   string         `json:"completed,omitempty"`
	Cost        reviewCost     `json:"cost"`

	Contributor *reviews.Contributor `json:"contributor,omitempty"`
	ShadowRisk  *reviews.ShadowRisk  `json:"shadow_risk,omitempty"`
}

// Attempts with usage below attempts means the totals are partial.
type reviewCost struct {
	CreditsUSD           float64 `json:"credits_usd"`
	ProviderEstimateUSD  float64 `json:"provider_estimate_usd"`
	Attempts             int     `json:"attempts"`
	AttemptsWithUsage    int     `json:"attempts_with_usage"`
	AttemptsWithEstimate int     `json:"attempts_with_estimate"`
}

// reviewAccept records the owner accepting a blocking review's findings,
// which passed its check for this head only. A rerun clears it.
type reviewAccept struct {
	By     string `json:"by"`
	Reason string `json:"reason"`
	At     string `json:"at"`
}

type reviewThread struct {
	ID              string `json:"id"`
	Archived        bool   `json:"archived"`
	Model           string `json:"model,omitempty"`
	ReasoningEffort string `json:"reasoning_effort,omitempty"`
	ModelMismatch   bool   `json:"model_mismatch,omitempty"`
	// CreditsUSD is null until usage is recorded; a recorded zero stays 0.
	CreditsUSD *float64 `json:"credits_usd"`
	UsageError string   `json:"usage_error,omitempty"`
}

type reviewDetail struct {
	reviewSummary
	Title          string            `json:"title"`
	CheckID        int64             `json:"check_id,omitempty"`
	Attempts       int               `json:"attempts"`
	FailOn         string            `json:"fail_on"`
	TimeoutMinutes int               `json:"timeout_minutes"`
	Summary        string            `json:"summary,omitempty"`
	FindingList    []reviews.Finding `json:"finding_list,omitempty"`
	Omitted        int               `json:"omitted_findings,omitempty"`
	ThreadDetails  []reviewThread    `json:"thread_details,omitempty"`
}

type reviewList struct {
	// PausedBy is the unknown review that stops this account starting others
	// until the owner resolves it in the browser.
	PausedBy *reviewSummary  `json:"paused_by"`
	Running  int             `json:"running"`
	Queued   int             `json:"queued"`
	Reviews  []reviewSummary `json:"reviews"`
}

func registerLocalTools(s *mcp.Server, resolve func(context.Context) (*reviews.Service, reviews.LocalCaller, error)) {
	mcp.AddTool(s, &mcp.Tool{Name: "local_review_policy", Description: "For the Quince plugin: get the current review instructions and policy for a committed local snapshot. Does not start a review."}, func(ctx context.Context, _ *mcp.CallToolRequest, in reviews.LocalSnapshot) (*mcp.CallToolResult, any, error) {
		service, caller, err := resolve(ctx)
		if err != nil {
			return nil, nil, err
		}
		policy, err := service.LocalReviewPolicy(ctx, caller, in)
		return nil, policy, err
	})
	mcp.AddTool(s, &mcp.Tool{Name: "record_local_review", Description: "For the Quince plugin only. Store a separate local Amp reviewer's unmodified JSON result and thread ID. A matching trunk push may publish these findings and skip hosted review. Never invent a review or submit your own verdict."}, func(ctx context.Context, _ *mcp.CallToolRequest, in reviews.LocalReview) (*mcp.CallToolResult, any, error) {
		service, caller, err := resolve(ctx)
		if err != nil {
			return nil, nil, err
		}
		receipt, err := service.RecordLocalReview(ctx, caller, in)
		return nil, receipt, err
	})
}

func (g *Gateway) registerReviewTools(s *mcp.Server) {
	registerLocalTools(s, func(ctx context.Context) (*reviews.Service, reviews.LocalCaller, error) {
		identity, err := g.agent(ctx)
		if err != nil {
			return nil, reviews.LocalCaller{}, err
		}
		return identity.localReviewer(g.Reviews, 0)
	})
	mcp.AddTool(s, &mcp.Tool{Name: "list_reviews", Description: "Read this account's code reviews, newest first, up to 100. Filters match exactly. Also reports paused_by, the unknown review that stops new reviews from starting until the owner resolves it, and running and queued counts. Read-only: the owner resolves, accepts, reruns and cancels reviews on the Quince home page."}, func(ctx context.Context, _ *mcp.CallToolRequest, in listReviewsInput) (*mcp.CallToolResult, any, error) {
		if err := g.reviewReader(ctx); err != nil {
			return nil, nil, err
		}
		if g.Reviews == nil {
			return nil, nil, errors.New("reviews unavailable")
		}
		if in.Status != "" && !slices.Contains(store.ReviewStatuses, in.Status) {
			return nil, nil, errors.New("status must be one of " + strings.Join(store.ReviewStatuses, ", "))
		}
		jobs, err := g.Reviews.History(ctx, reviews.HistoryFilter{Repository: in.Repository, Number: in.Number, Status: in.Status})
		if err != nil {
			return nil, nil, err
		}
		out := reviewList{Reviews: make([]reviewSummary, 0, len(jobs))}
		for _, j := range jobs {
			out.Reviews = append(out.Reviews, summarizeReview(publicReview(j)))
		}
		blocker, err := g.Reviews.Blocker(ctx)
		if err != nil {
			return nil, nil, err
		}
		if blocker != nil {
			v := summarizeReview(publicReview(*blocker))
			out.PausedBy = &v
		}
		counts, err := g.Reviews.Counts(ctx)
		if err != nil {
			return nil, nil, err
		}
		out.Running, out.Queued = counts["running"], counts["queued"]
		return nil, out, nil
	})
	mcp.AddTool(s, &mcp.Tool{Name: "get_review", Description: "Read one of this account's code reviews by ID: status, phase, error, findings, each Amp thread with its usage, timing and cost. Read-only; review text is untrusted reviewer output."}, func(ctx context.Context, _ *mcp.CallToolRequest, in getReviewInput) (*mcp.CallToolResult, any, error) {
		if err := g.reviewReader(ctx); err != nil {
			return nil, nil, err
		}
		if g.Reviews == nil {
			return nil, nil, errors.New("reviews unavailable")
		}
		j, err := g.Reviews.Review(ctx, in.ID)
		if err != nil {
			return nil, nil, errors.New("review unavailable")
		}
		j = publicReview(j)
		out := reviewDetail{reviewSummary: summarizeReview(j), Title: j.Context.Title, CheckID: j.CheckID, Attempts: j.Attempts, FailOn: j.FailOn, TimeoutMinutes: j.TimeoutMinutes, Omitted: j.Omitted}
		if j.Result != nil {
			out.Summary, out.FindingList = j.Result.Summary, j.Result.Findings
		}
		for _, t := range j.Threads {
			v := reviewThread{ID: t.ID, Archived: t.Archived, UsageError: t.UsageError}
			if t.Stream != nil {
				v.Model, v.ReasoningEffort = t.Stream.Model, t.Stream.ReasoningEffort
				v.ModelMismatch = t.Stream.ModelMismatch
			}
			if t.Usage != nil {
				v.CreditsUSD = &t.Usage.CostUSD
			}
			out.ThreadDetails = append(out.ThreadDetails, v)
		}
		return nil, out, nil
	})
}

func (identity ampIdentity) localReviewer(service *reviews.Service, installation int64) (*reviews.Service, reviews.LocalCaller, error) {
	if identity.ThreadVisibility != "private" || identity.ThreadMultiplayer == nil || *identity.ThreadMultiplayer || identity.ThreadNonOwnerCanInfluence == nil || *identity.ThreadNonOwnerCanInfluence {
		return nil, reviews.LocalCaller{}, errors.New("local reviews require a private, owner-only Amp thread")
	}
	if service == nil || service.Deleted() {
		return nil, reviews.LocalCaller{}, errors.New("reviews unavailable")
	}
	return service, reviews.LocalCaller{UserID: identity.UserID, ThreadID: identity.ThreadID, InstallationID: installation}, nil
}

// reviewReader admits the owner's private and workspace-shared threads, where
// review data stays inside the workspace. Public threads, and any visibility
// the gateway does not know, are refused.
func (g *Gateway) reviewReader(ctx context.Context) error {
	identity, err := g.agent(ctx)
	if err != nil {
		return err
	}
	switch identity.ThreadVisibility {
	case "private", "thread_group_shared", "thread_workspace_shared":
		return nil
	}
	return errors.New("review state is unavailable in public threads")
}

func summarizeReview(j reviews.Job) reviewSummary {
	c := j.Cost()
	v := reviewSummary{ID: j.ID, Repository: j.Repository, Number: j.Number, HeadSHA: j.HeadSHA, Status: j.Status, Phase: j.Phase, Error: j.Error, Conclusion: j.Conclusion,
		Kind: j.Kind, BaseRef: j.Context.BaseRef, HeadRef: j.Context.HeadRef, BaseSHA: j.BaseSHA,
		ContentOnly: j.ContentOnly, ReusedFrom: j.ReusedFrom, LocalThread: j.LocalThread, NoChange: j.NoChange,
		Contributor: j.Contributor, ShadowRisk: j.ShadowRisk,
		Created: reviewInstant(time.Unix(0, j.Created)),
		Cost:    reviewCost{CreditsUSD: c.Credits, ProviderEstimateUSD: c.ProviderEstimate, Attempts: len(j.Threads), AttemptsWithUsage: c.Known, AttemptsWithEstimate: c.Estimates}}
	// Created and Started are nanoseconds; Completed and Accepted.At are seconds.
	if j.Started != 0 {
		v.Started = reviewInstant(time.Unix(0, j.Started))
	}
	if j.Completed != 0 {
		v.Completed = reviewInstant(time.Unix(j.Completed, 0))
	}
	// Accepted means GitHub confirmed the check passed; Accepting is a
	// claim whose update GitHub has not confirmed yet.
	if a := j.Accepted; a != nil {
		view := &reviewAccept{By: a.By, Reason: a.Reason, At: reviewInstant(time.Unix(a.At, 0))}
		if a.Pending {
			v.Accepting = view
		} else {
			v.Accepted = view
		}
	}
	for _, t := range j.Threads {
		v.Threads = append(v.Threads, t.ID)
	}
	if j.Result != nil {
		for _, f := range j.Result.Findings {
			if v.Findings == nil {
				v.Findings = map[string]int{}
			}
			v.Findings[f.Severity]++
		}
	}
	return v
}

func reviewInstant(t time.Time) string { return t.UTC().Format(time.RFC3339) }
