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
	"regexp"
	"slices"
	"strings"
	"time"
)

// Select again for recovery and cleanup using the job's bound credential.
// Never retry a scoped operation with the host CLI or another credential.
func (s *Service) executor(key string) Executor {
	if scopedToken(key) {
		return s.scoped
	}
	return s.amp
}

type httpAmp struct{ transport http.RoundTripper }

func scopedToken(key string) bool { return strings.HasPrefix(key, "amp_pat_") }

var projectIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var errScopedUsage = errors.New("Usage unavailable with a scoped Amp token")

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

// PATs cannot look up projects. Require the operator's immutable project ID
// and check the four permissions, including metadata write for archival.
func (a httpAmp) Project(ctx context.Context, key, project string) error {
	if !projectIDPattern.MatchString(project) {
		return errors.New("invalid Amp project UUID")
	}
	var result struct {
		Actor struct {
			ID, Type string
			Scopes   []string
		}
	}
	if err := a.request(ctx, key, "GET", "actor", nil, 200, &result); err != nil {
		return err
	}
	actor := result.Actor
	slices.Sort(actor.Scopes)
	if actor.Type != "user" || actor.ID == "" || !slices.Equal(actor.Scopes, []string{"amp.api:threads.contents:read", "amp.api:threads.meta:read", "amp.api:threads.meta:write", "amp.api:threads:write"}) {
		return errors.New("invalid scoped Amp review token")
	}
	return nil
}

func (a httpAmp) Execute(ctx context.Context, key, mode string, j Job, onThread func(string) error, _ func(string, StreamUsage)) (string, error) {
	visibility := j.Visibility
	if visibility == "workspace" {
		visibility = "workspace_shared"
	}
	body := map[string]any{
		"project": j.Project, "message": prompt(j), "title": launchTitle(j, mode),
		"model": mode, "visibility": visibility, "labels": []string{"quince"},
		"orbProvider": "builtin", "orbSandbox": "isolated",
	}
	var result struct{ Thread struct{ ID, Model string } }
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
	if result.Thread.Model != mode {
		if a.Archive(context.WithoutCancel(ctx), key, id) != nil {
			return "", errAmbiguous
		}
		return "", errors.New("Amp started an unexpected review model")
	}
	defer func() {
		// A credential rotation can leave maintenance without this key.
		// Shutdown alone must leave the review running for recovery.
		if errors.Is(context.Cause(ctx), errStopped) || errors.Is(context.Cause(ctx), errTimedOut) {
			_ = a.Archive(context.WithoutCancel(ctx), key, id)
		}
	}()
	if onThread(id) != nil {
		return "", errAmbiguous
	}
	for {
		m, err := a.metadata(ctx, key, id)
		if err != nil {
			return "", errAmbiguous
		}
		if m.AgentState.State == "idle" {
			return a.answer(ctx, key, m, j)
		}
		if sleep(ctx, 10*time.Second) != nil {
			return "", errAmbiguous
		}
	}
}

type threadMetadata struct {
	ID, ProjectID string
	AgentState    struct{ State string }
	Stats         struct{ UserMessageCount int }
	Repositories  []struct{ URL string }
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
	return err == nil && m.AgentState.State == "idle", err
}

func (a httpAmp) Answer(ctx context.Context, key, id string, j Job) (string, error) {
	m, err := a.metadata(ctx, key, id)
	if err != nil || m.AgentState.State != "idle" {
		return "", errAmbiguous
	}
	return a.answer(ctx, key, m, j)
}

func (a httpAmp) answer(ctx context.Context, key string, m threadMetadata, j Job) (string, error) {
	if m.Stats.UserMessageCount != 1 {
		return "", errors.New("expected a single review prompt in the Amp thread")
	}
	if m.ProjectID != j.Project || len(m.Repositories) != 1 || !strings.EqualFold(m.Repositories[0].URL, "https://github.com/"+j.Repository) {
		return "", errors.New("Amp thread does not match the configured project and repository")
	}
	// Messages are oldest first. Only the final page can end the review.
	path := "threads/" + m.ID + "/messages?limit=100"
	query := path
	for range 20 {
		var page threadMessages
		if err := a.request(ctx, key, "GET", query, nil, 200, &page); err != nil {
			return "", err
		}
		if page.NextCursor == "" {
			return page.finalAnswer(), nil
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
// title-only match to a thread whose model and sandbox we cannot confirm.
func (httpAmp) Launched(context.Context, string, []string, time.Time) ([]listedThread, bool, error) {
	return nil, false, nil
}
