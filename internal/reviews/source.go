package reviews

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"ampcode.com/lox/quince/internal/store"
)

// SetSourceURL configures the dedicated OIDC audience before workers start.
func (s *Service) SetSourceURL(url string) { s.scoped.sourceURL = url }

// A review without a download must never pass, even after a restart. The
// receipt is not an access credential; only the matching thread can get it.
func receipt(key, thread string) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte("quince-source/v1:" + thread))
	return hex.EncodeToString(mac.Sum(nil))
}

var errReviewSource = errors.New("reviewer could not retrieve or verify the source")

// A failed download has no receipt. Only pass fixed diagnostics to GitHub,
// never unverified reviewer text or an upstream response body.
func verifySource(text, key, thread string) error {
	var r struct {
		SourceReceipt string
		SourceError   int
	}
	if json.Unmarshal([]byte(reviewJSON(text)), &r) != nil {
		return fmt.Errorf("%w: no valid response with a source receipt", errReviewSource)
	}
	switch r.SourceError {
	case 413:
		return fmt.Errorf("%w: Git pack exceeds %d MiB (HTTP 413)", errReviewSource, packLimit>>20)
	case 401, 403, 404, 429, 500, 502, 503, 504:
		return fmt.Errorf("%w: HTTP %d", errReviewSource, r.SourceError)
	case 0:
		if r.SourceReceipt == receipt(key, thread) {
			return nil
		}
		return fmt.Errorf("%w: missing or incorrect source receipt", errReviewSource)
	default:
		return errReviewSource
	}
}

func sourcePrompt(j Job, audience string) string {
	// Only the frozen comparison endpoints are available, not earlier reviews.
	j.Previous = nil
	return fmt.Sprintf(`Review %s. First retrieve the frozen Git pack from %s/%s. Use a single Python process to capture amp orb id-token --audience %s --ttl-seconds 60 and GET that URL without redirects. Set both headers on every request: Authorization: Bearer <token> and User-Agent: Quince-Reviewer/1.0 (+https://quince.sh). Never log, save or pass the token in arguments. Quince may still be recording your thread. On HTTP 403, 5xx or connection failure retry up to three times, waiting 10 seconds and minting a fresh token each time. Never contact GitHub or use other credentials.
Verify the pack SHA256 against X-Quince-SHA256 and keep X-Quince-Receipt for the final JSON. In a fresh git init with hooks disabled write %s and %s (one SHA per line) to .git/shallow, import with git index-pack --stdin, check out the second SHA detached and verify HEAD. Use git diff %s %s (GitHub's merge base and the exact PR head). Do not add remotes or initialise submodules.
If retrieval or verification fails, stop and return only {"sourceError":403}, replacing 403 with the actual HTTP error status or -1 for a non-HTTP failure. Do not retry HTTP 413. Only after verification succeeds, follow the review instructions and output format below.
`, j.String(), audience, j.ID, audience, j.MergeBase, j.HeadSHA, j.MergeBase, j.HeadSHA) + instructions(j)
}

// Reconstruct the grant from the durable launch checkpoint, never a title,
// repository supplied by the caller, or a process-local registration.
func (s *Service) sourceJob(ctx context.Context, id, thread string) (Job, App, bool) {
	j, err := s.get(ctx, id)
	if err != nil || j.Project != Projectless || j.Visibility != "private" || j.Stopped || j.Status != store.ReviewRunning {
		return Job{}, App{}, false
	}
	deadline := time.Unix(0, max(j.Started, j.Attempted)).Add(jobTimeout(j))
	if time.Now().After(deadline) || (j.Phase != "reviewing" && j.Phase != "escalating" && j.Phase != "starting_thread") {
		return Job{}, App{}, false
	}
	if !slices.ContainsFunc(j.Threads, func(t Thread) bool { return t.ID == thread && !t.Archived }) {
		return Job{}, App{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.authorized(j)
	return j, a, ok && scopedToken(a.AmpKey) && hash(a.AmpKey) == j.ExecutionBinding
}

// Bound concurrent packing independently of the worker slots held by callers.
var packing = make(chan struct{}, 2)

// ServeSource receives an authenticated private, projectless workload identity.
func (s *Service) ServeSource(w http.ResponseWriter, r *http.Request, user, thread string) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	deadline, _ := ctx.Deadline()
	_ = http.NewResponseController(w).SetWriteDeadline(deadline)
	j, a, ok := s.sourceJob(ctx, r.PathValue("job"), thread)
	if !ok {
		w.WriteHeader(403)
		return
	}
	actor, err := s.scoped.actor(ctx, a.AmpKey)
	if err != nil {
		w.WriteHeader(503)
		return
	}
	if actor != user {
		w.WriteHeader(403)
		return
	}
	select {
	case packing <- struct{}{}:
		defer func() { <-packing }()
	case <-ctx.Done():
		w.WriteHeader(503)
		return
	}
	gh, err := s.github.repositorySession(ctx, a, j.Repository, map[string]string{"contents": "read", "pull_requests": "read"})
	if err != nil {
		w.WriteHeader(502)
		return
	}
	current, err := gh.current(ctx, j)
	if err != nil {
		w.WriteHeader(502)
		return
	}
	if !current {
		w.WriteHeader(403)
		return
	}
	pack, err := reviewPack(ctx, "https://github.com/"+j.Repository+".git", gh.token, j.MergeBase, j.HeadSHA)
	if errors.Is(err, errPackTooLarge) {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	if err != nil {
		w.WriteHeader(502)
		return
	}
	if _, _, ok := s.sourceJob(ctx, j.ID, thread); !ok {
		w.WriteHeader(403)
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "application/x-git-packed-objects")
	w.Header().Set("X-Quince-SHA256", fmt.Sprintf("%x", sha256.Sum256(pack)))
	w.Header().Set("X-Quince-Receipt", receipt(a.AmpKey, thread))
	w.Write(pack)
}

const packLimit = 128 << 20

var errPackTooLarge = errors.New("review source exceeds the Git pack size limit")

// Build a self-contained two-snapshot pack. Never check out or run PR files
// on the server, inherit host Git credentials, or persist a remote URL.
func reviewPack(ctx context.Context, remote, token, base, head string) ([]byte, error) {
	if !shaPattern.MatchString(base) || !shaPattern.MatchString(head) {
		return nil, errors.New("invalid source revisions")
	}
	dir, err := os.MkdirTemp("", "quince-pack-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	command := func(name string, args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0"}
		cmd.WaitDelay = 5 * time.Second
		return cmd
	}
	if err := command("git", "init", "--bare", "-q").Run(); err != nil {
		return nil, err
	}
	// Force a single incoming pack rather than loose objects. Limit its file
	// size before Git writes it, independently of the repacked response cap.
	fetch := command("/bin/sh", "-c", fmt.Sprintf(`ulimit -f %d && exec git "$@"`, packLimit/512), "fetch",
		"-c", "fetch.unpackLimit=1", "-c", "http.followRedirects=false", "fetch", "--no-tags", "--no-recurse-submodules", "--depth=1", remote, base, head)
	auth := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
	fetch.Env = append(fetch.Env, "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.extraHeader", "GIT_CONFIG_VALUE_0=Authorization: Basic "+auth)
	if err := fetch.Run(); err != nil {
		// When SIGXFSZ kills index-pack, fetch only reports exit status 128.
		files, _ := filepath.Glob(filepath.Join(dir, "objects/pack/*"))
		for _, file := range files {
			if info, statErr := os.Stat(file); statErr == nil && info.Size() >= packLimit {
				return nil, errPackTooLarge
			}
		}
		return nil, err
	}
	pack := command("git", "pack-objects", "--stdout", "--revs", "--threads=1", "--window-memory=32m")
	pack.Stdin = strings.NewReader(base + "\n" + head + "\n")
	stdout, err := pack.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := pack.Start(); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(stdout, packLimit+1))
	stdout.Close()
	waitErr := pack.Wait()
	if len(data) > packLimit {
		return nil, errPackTooLarge
	}
	return data, errors.Join(err, waitErr)
}
