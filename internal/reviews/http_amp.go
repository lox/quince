package reviews

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"ampcode.com/lox/quince/internal/store"
)

// Select again for recovery and cleanup using the job's bound credential.
// Never retry a scoped operation with the host CLI or another credential.
func (s *Service) executor(key string, j Job) runner {
	if scopedToken(key) {
		a := s.scoped
		a.store, a.attempt = s.store, j.sourceAttempt()
		a.primaryPin = j.PrimaryPin
		return a
	}
	return s.amp
}

type httpAmp struct {
	transport  http.RoundTripper
	sourceURL  string
	store      *store.Store
	attempt    string
	primaryPin *reviewerPin
}

func scopedToken(key string) bool { return strings.HasPrefix(key, "amp_pat_") }

// Projectless cannot collide with a namespace/project or a retired pilot UUID.
const Projectless = "Projectless"

var errScopedUsage = errors.New("Charges unavailable with a scoped Amp token")

func (a httpAmp) request(ctx context.Context, key, method, path string, body any, want int, out any) error {
	var data []byte
	if body != nil {
		var err error
		data, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://ampcode.com/api/v2/"+path, bytes.NewReader(data))
	if err != nil {
		return errors.New("invalid Amp request")
	}
	req.Header.Set("Authorization", "Bearer "+key)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := http.Client{Transport: a.transport, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return errAmbiguous
	}
	defer resp.Body.Close()
	if resp.StatusCode != want {
		switch resp.StatusCode {
		case 400, 401, 402, 403, 404, 429:
			return fmt.Errorf("Amp rejected the request (HTTP %d)", resp.StatusCode)
		}
		return errAmbiguous
	}
	if out == nil {
		return nil
	}
	const limit = 32 << 20
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(b) > limit || json.Unmarshal(b, out) != nil {
		return errAmbiguous
	}
	return nil
}

func (a httpAmp) actor(ctx context.Context, key string) (string, error) {
	if a.sourceURL == "" {
		return "", errors.New("projectless reviews require a source endpoint")
	}
	var result struct {
		Actor struct {
			ID, Type string
			Scopes   []string
		}
	}
	if err := a.request(ctx, key, "GET", "actor", nil, 200, &result); err != nil {
		return "", errors.New("could not verify the scoped Amp token")
	}
	actor := result.Actor
	slices.Sort(actor.Scopes)
	if actor.Type != "user" || !strings.HasPrefix(actor.ID, "user_sa_") || !slices.Equal(actor.Scopes, []string{"amp.api:threads.contents:read", "amp.api:threads.meta:read", "amp.api:threads.meta:write", "amp.api:threads:write"}) {
		return "", errors.New("use a service account token with only thread creation, metadata read and write, and contents read")
	}
	return actor.ID, nil
}

type reviewerPin struct{ Model, ReasoningEffort string }

// Keep these in sync with docs/reviews/pinned-models.js. HTTP threads do not
// load the mapped-project plugin that defines the CLI modes.
var projectlessModels = map[string]reviewerPin{
	ReviewMode:     {localModel, "medium"},
	EscalationMode: {"deepseek/deepseek-v4.1-flash", "high"},
}

var errReviewModel = errors.New("Amp did not confirm the requested reviewer model and reasoning effort")

func (a httpAmp) Execute(ctx context.Context, key, mode string, j Job, onThread func(string) error, onUsage func(string, StreamUsage)) (string, error) {
	if j.Visibility != "private" || j.Project != Projectless || !shaPattern.MatchString(j.MergeBase) {
		return "", errors.New("projectless reviews require private visibility and a verified merge base")
	}
	pin, ok := projectlessModels[mode]
	if !ok {
		return "", errors.New("unknown projectless reviewer mode")
	}
	body := map[string]any{
		"message": sourcePrompt(j, a.sourceURL), "title": launchTitle(j, mode),
		"visibility": "private", "orbProvider": "builtin",
		"model": pin.Model, "reasoningEffort": pin.ReasoningEffort,
	}
	var result struct{ Thread struct{ ID string } }
	// Once dispatched, collect the ID even on cancellation so we can stop
	// the remote run. The client timeout still bounds the request.
	if ctx.Err() != nil {
		return "", errCancelled
	}
	if err := a.request(context.WithoutCancel(ctx), key, "POST", "threads", body, 201, &result); err != nil {
		return "", err
	}
	id := result.Thread.ID
	if !ValidThreadID(id) {
		return "", errAmbiguous
	}
	defer func() {
		// A credential rotation can leave maintenance without this key.
		// Shutdown alone must leave the review running for recovery.
		if errors.Is(context.Cause(ctx), errStopped) || errors.Is(context.Cause(ctx), errTimedOut) {
			_ = a.Archive(context.WithoutCancel(ctx), key, id)
		}
	}()
	if err := onThread(id); err != nil {
		if ctx.Err() == nil {
			_ = a.Archive(context.WithoutCancel(ctx), key, id)
		}
		return "", errAmbiguous
	}
	for {
		m, err := a.metadata(ctx, key, id)
		// Keep the grant active through transient read failures. Never retry creation.
		if err == nil && m.stopped() {
			if m.AgentState.State == "error" {
				return "", errors.New("Amp stopped on an error without completing the review")
			}
			var usage StreamUsage
			text, err := a.answer(ctx, key, m, &pin, &usage)
			if usage.Model != "" || usage.ModelMismatch {
				onUsage(id, usage)
			}
			return text, err
		}
		if sleep(ctx, 10*time.Second) != nil {
			return "", errAmbiguous
		}
	}
}

type threadMetadata struct {
	ID, ProjectID, CreatorUserID string
	Archived                     bool
	AgentState                   struct {
		State     string
		UpdatedAt time.Time
	}
	Stats        *struct{ UserMessageCount int }
	Repositories []struct{ URL string }
}

// Amp can retry a failed turn. Allow one minute from the reported error,
// including across restarts. Cleanup archives the thread after failure.
func (m threadMetadata) stopped() bool {
	return m.AgentState.State == "idle" || m.AgentState.State == "error" && (m.Archived || time.Since(m.AgentState.UpdatedAt) >= time.Minute)
}

func (a httpAmp) metadata(ctx context.Context, key, id string) (threadMetadata, error) {
	var m threadMetadata
	if !ValidThreadID(id) {
		return m, errors.New("invalid Amp thread ID")
	}
	if err := a.request(ctx, key, "GET", "threads/"+id+"/metadata", nil, 200, &m); err != nil {
		return m, err
	}
	if m.ID != id {
		return m, errAmbiguous
	}
	return m, nil
}

func (a httpAmp) Stopped(ctx context.Context, key, id string) (bool, error) {
	m, err := a.metadata(ctx, key, id)
	return err == nil && m.stopped(), err
}

func (a httpAmp) Answer(ctx context.Context, key string, thread *Thread) (string, error) {
	m, err := a.metadata(ctx, key, thread.ID)
	if err != nil || !m.stopped() {
		return "", errAmbiguous
	}
	if m.AgentState.State == "error" {
		return "", nil
	}
	// Restart recovery only publishes the primary review.
	var usage StreamUsage
	text, err := a.answer(ctx, key, m, a.primaryPin, &usage)
	if usage.Model != "" || usage.ModelMismatch {
		thread.Stream = &usage
	}
	return text, err
}

func (a httpAmp) answer(ctx context.Context, key string, m threadMetadata, pin *reviewerPin, usage *StreamUsage) (string, error) {
	actor, err := a.actor(ctx, key)
	if err != nil {
		return "", errAmbiguous
	}
	if m.CreatorUserID != actor || m.ProjectID != "" || len(m.Repositories) != 0 || m.Stats != nil && m.Stats.UserMessageCount != 1 {
		return "", nil
	}
	// Messages are oldest first. Only the final page can end the review.
	path := "threads/" + m.ID + "/messages?limit=100"
	query := path
	users := 0
	for range 20 {
		var page struct {
			NextCursor string
			Messages   []struct {
				Role    string
				Usage   StreamUsage
				Content []struct{ Type, Text string }
				State   *struct{ Type, StopReason string }
			}
		}
		if err := a.request(ctx, key, "GET", query, nil, 200, &page); err != nil {
			return "", errAmbiguous
		}
		for _, msg := range page.Messages {
			if msg.Role == "assistant" && pin != nil {
				// Amp reports the provider's name, sometimes without its prefix.
				_, bare, _ := strings.Cut(pin.Model, "/")
				usage.Model, usage.ReasoningEffort = msg.Usage.Model, msg.Usage.ReasoningEffort
				if (usage.Model != pin.Model && usage.Model != bare) || usage.ReasoningEffort != pin.ReasoningEffort {
					usage.ModelMismatch = true
					return "", errReviewModel
				}
			}
			if msg.Role == "user" && slices.ContainsFunc(msg.Content, func(b struct{ Type, Text string }) bool { return b.Type == "text" || b.Type == "image" }) {
				users++
			}
		}
		if page.NextCursor == "" {
			if users != 1 || len(page.Messages) == 0 {
				return "", nil
			}
			msg := page.Messages[len(page.Messages)-1]
			if msg.Role != "assistant" || msg.State != nil && (msg.State.Type != "complete" || msg.State.StopReason != "end_turn") {
				return "", nil
			}
			var text strings.Builder
			for _, block := range msg.Content {
				if block.Type == "text" {
					text.WriteString(block.Text)
				}
			}
			if err := a.verifySource(ctx, text.String(), actor, m.ID); err != nil {
				return "", err
			}
			return text.String(), nil
		}
		query = path + "&cursor=" + url.QueryEscape(page.NextCursor)
	}
	return "", errors.New("Amp review exceeded the message limit")
}

func (a httpAmp) Archive(ctx context.Context, key, id string) error {
	if !ValidThreadID(id) {
		return errors.New("invalid Amp thread ID")
	}
	return a.request(ctx, key, "PATCH", "experimental/threads/"+id, map[string]bool{"archived": true}, 204, nil)
}

func (httpAmp) Usage(context.Context, string, string) (*Usage, error) { return nil, errScopedUsage }

// The PAT listing excludes empty and archived threads. A missing create
// response therefore requires owner reconciliation, never a replay or a
// title-only match that could grant another thread source access.
func (httpAmp) Launched(context.Context, string, []string, time.Time) ([]listedThread, bool, error) {
	return nil, false, nil
}
