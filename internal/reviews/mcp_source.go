package reviews

import (
	"context"
	"crypto/rand"
	"errors"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// A worker slot owns one bare repository, shared by its two reviewers. Never
// acquire this lock under Service.mu: a read rechecks the grant before returning.
type reviewSource struct {
	mu                        sync.Mutex
	closed                    bool
	dir, actor, attempt, diff string
	cursors                   map[string]map[int]string
}

func (r *reviewSource) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	if r.dir != "" {
		os.RemoveAll(r.dir)
	}
}

// SourceReview looks only at jobs holding a worker slot, including recovered
// attempts. The persisted thread checkpoint is authoritative, not discovery.
func (s *Service) SourceReview(ctx context.Context, thread string) string {
	s.mu.Lock()
	ids := slices.Collect(maps.Keys(s.active))
	s.mu.Unlock()
	for _, id := range ids {
		if _, _, ok := s.sourceJob(ctx, id, thread); ok {
			return id
		}
	}
	return ""
}

type SourceRequest struct {
	Tool, Side, Path, Cursor string
	Offset                   int
}

type SourcePage struct {
	Text       string `json:"text"`
	Next       string `json:"next,omitempty"`
	NextOffset int    `json:"nextOffset,omitempty"`
	Done       bool   `json:"done"`
}

var ErrSourceDenied = errors.New("no active private review for this thread")

// ReadSource takes routing information from the verified MCP request only.
func (s *Service) ReadSource(ctx context.Context, id, actor, thread string, req SourceRequest) (SourcePage, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	s.mu.Lock()
	r := s.active[id].source
	s.mu.Unlock()
	if r == nil {
		return SourcePage{}, ErrSourceDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	j, a, ok := s.sourceJob(ctx, id, thread)
	if !ok || !j.MCPSource || r.closed {
		return SourcePage{}, ErrSourceDenied
	}
	if r.dir == "" {
		user, err := s.scoped.actor(ctx, a.AmpKey)
		if err != nil || user != actor {
			return SourcePage{}, ErrSourceDenied
		}
		if err := r.load(ctx, s, a, j, user); err != nil {
			return SourcePage{}, err
		}
	}
	if r.actor != actor || r.attempt != j.sourceAttempt() {
		return SourcePage{}, ErrSourceDenied
	}
	page, err := r.page(ctx, j, thread, req)
	if err != nil {
		return SourcePage{}, err
	}
	if live, _, ok := s.sourceJob(ctx, id, thread); !ok || live.sourceAttempt() != r.attempt {
		return SourcePage{}, ErrSourceDenied
	}
	if req.Tool == "get_review_diff" && page.Done {
		if err := s.store.SaveToken(ctx, sourceKey(r.attempt, thread), []byte(actor)); err != nil {
			return SourcePage{}, errors.New("could not record diff delivery")
		}
	}
	return page, nil
}

func (r *reviewSource) load(ctx context.Context, s *Service, a App, j Job, user string) error {
	select {
	case packing <- struct{}{}:
		defer func() { <-packing }()
	case <-ctx.Done():
		return ctx.Err()
	}
	unavailable := errors.New("could not prepare frozen source")
	gh, err := s.github.repositorySession(ctx, a, j.Repository, map[string]string{"contents": "read", "pull_requests": "read"})
	if err != nil {
		return unavailable
	}
	current, err := gh.current(ctx, j)
	if err != nil || !current {
		return unavailable
	}
	dir, err := os.MkdirTemp("", "quince-review-*")
	if err != nil {
		return unavailable
	}
	if err := fetchSource(ctx, dir, "https://github.com/"+j.Repository+".git", gh.token, j.MergeBase, j.HeadSHA); err != nil {
		os.RemoveAll(dir)
		if errors.Is(err, errPackTooLarge) {
			return errPackTooLarge
		}
		return unavailable
	}
	r.dir, r.actor, r.attempt = dir, user, j.sourceAttempt()
	return nil
}

func (r *reviewSource) text(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	data, err := sourceOutput(sourceCommand(ctx, r.dir, "git", args...), 4<<20)
	if err != nil || !utf8.Valid(data) || slices.Contains(data, byte(0)) {
		return "", errors.New("source unavailable, binary or over 4 MiB")
	}
	return string(data), nil
}

func (r *reviewSource) page(ctx context.Context, j Job, thread string, req SourceRequest) (SourcePage, error) {
	var text string
	var err error
	offset := req.Offset
	var cursors map[int]string
	switch req.Tool {
	case "get_review_diff":
		if r.cursors == nil {
			r.diff, err = r.text(ctx, "diff", "--no-ext-diff", "--no-textconv", j.MergeBase, j.HeadSHA, "--")
			if err != nil {
				return SourcePage{}, err
			}
			r.cursors = make(map[string]map[int]string)
		}
		text = r.diff
		cursors = r.cursors[thread]
		if cursors == nil {
			cursors = make(map[int]string)
			r.cursors[thread] = cursors
		}
		// Only a cursor sent with a page can advance the reader. The last
		// cursor acknowledges delivery even for a single-page or empty diff.
		offset = 0
		if req.Cursor != "" {
			offset = -1
			for pos, c := range cursors {
				if c == req.Cursor {
					offset = pos
					break
				}
			}
			if offset < 0 {
				return SourcePage{}, errors.New("invalid or expired cursor; restart the diff")
			}
			if offset == len(text) {
				return SourcePage{Done: true}, nil
			}
		}
	case "list_review_files", "read_review_file":
		rev := map[string]string{"base": j.MergeBase, "head": j.HeadSHA}[req.Side]
		if rev == "" {
			return SourcePage{}, errors.New("expected base or head")
		}
		if req.Tool == "list_review_files" {
			text, err = r.text(ctx, "-c", "core.quotePath=false", "ls-tree", "-r", "--name-only", rev)
		} else {
			if !fs.ValidPath(req.Path) || req.Path == "." || strings.ContainsRune(req.Path, 0) {
				return SourcePage{}, errors.New("expected an exact tracked path")
			}
			text, err = r.text(ctx, "cat-file", "blob", rev+":"+req.Path)
		}
		if err != nil {
			return SourcePage{}, err
		}
	default:
		return SourcePage{}, ErrSourceDenied
	}
	if offset < 0 || offset > len(text) || offset < len(text) && !utf8.RuneStart(text[offset]) {
		return SourcePage{}, errors.New("invalid offset")
	}
	end := min(len(text), offset+16384)
	for end < len(text) && !utf8.RuneStart(text[end]) {
		end--
	}
	page := SourcePage{Text: text[offset:end]}
	if cursors != nil {
		if cursors[end] == "" {
			cursors[end] = rand.Text()
		}
		page.Next = cursors[end]
	} else if end < len(text) {
		page.NextOffset = end
	} else {
		page.Done = true
	}
	return page, nil
}
