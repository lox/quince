package reviews

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Executor is the consumed Amp boundary. No GitHub credential enters it.
type Executor interface {
	runner
	// Project confirms the execution key can launch threads in the project.
	Project(ctx context.Context, key, project string) error
	Projects(ctx context.Context, key string) (map[string][]string, error)
}

type runner interface {
	// Execute reports each thread when the stream names it, and the stream's
	// own usage for that thread when each CLI call ends.
	Execute(ctx context.Context, key, mode string, j Job, onThread func(string) error, onUsage func(string, StreamUsage)) (string, error)
	Archive(context.Context, string, string) error
	Usage(context.Context, string, string) (*Usage, error)
	// Stopped reports whether Amp shows the thread's executor idle. Errors
	// and any other state mean the thread may still be spending credits.
	Stopped(context.Context, string, string) (bool, error)
	// Answer returns a stopped thread's final answer, or "" if it has none.
	Answer(ctx context.Context, key, id string) (string, error)
	// Launched lists threads with any of titles updated since. covered reports
	// whether the listing reaches back to since, so no match proves none exists.
	Launched(ctx context.Context, key string, titles []string, since time.Time) (threads []listedThread, covered bool, err error)
}

// launchTitle names a job's threads uniquely, and each reviewer's apart, so
// recovery can find a thread whose launch was interrupted before the stream
// named it and know which reviewer it is.
func launchTitle(j Job, mode string) string {
	token := j.ID
	if len(token) > 8 {
		token = token[:8]
	}
	if mode == EscalationMode {
		token = hash([]string{j.ID, mode})[:12]
	}
	return "Review " + j.String() + " · " + token
}

// CLI uses the same stream protocol as @ampcode/sdk, without a JS service.
// Binary must be an operator-installed absolute path, never browser input.
type CLI struct{ Binary string }

var (
	errAmbiguous = errors.New("Amp execution outcome unknown; inspect the linked thread before rerunning")
	errTransient = errors.New("Amp reported a terminal transient failure")
	errCancelled = errors.New("Amp review cancelled")
	// errStopped is the cause of an explicit job stop, as opposed to shutdown.
	errStopped = errors.New("review stopped")
	// ErrFinishing means a stop arrived after the review began recording its outcome.
	ErrFinishing = errors.New("review is finishing; refresh to see its outcome")
	// errTimedOut is the cause of a job reaching its own time limit.
	errTimedOut = errors.New("review timed out")
	// errUnauthorized means the integration was paused or reconfigured.
	errUnauthorized = errors.New("review authorization changed")
)

func (c CLI) command(ctx context.Context, key string, args ...string) (*exec.Cmd, func(), error) {
	if key == "" {
		return nil, nil, errors.New("Amp execution key is required")
	}
	if strings.HasPrefix(key, "amp_pat_") {
		return nil, nil, errors.New("scoped tokens cannot run the Amp CLI")
	}
	binary := c.Binary
	if binary == "" {
		var err error
		binary, err = exec.LookPath("amp")
		if err != nil {
			return nil, nil, errors.New("Amp CLI is not installed")
		}
	}
	binary, err := filepath.Abs(binary)
	if err != nil {
		return nil, nil, err
	}
	home, err := os.MkdirTemp("", "gateway-review-*")
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() { _ = os.RemoveAll(home) }
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Dir = home
	// Do not inherit service credentials, saved CLI accounts, local plugins,
	// project inference, proxy overrides or this hosting orb's identity.
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "XDG_CONFIG_HOME=" + home + "/config", "XDG_CACHE_HOME=" + home + "/cache", "AMP_API_KEY=" + key, "AMP_URL=https://ampcode.com", "NO_COLOR=1"}
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 10 * time.Second
	cmd.Stderr = io.Discard // Provider diagnostics can contain credentials/content.
	return cmd, cleanup, nil
}

func (c CLI) Execute(ctx context.Context, key, mode string, j Job, onThread func(string) error, onUsage func(string, StreamUsage)) (string, error) {
	return ReviewWithRetries(ctx, prompt(j), func(a ReviewAttempt) (string, string, error) {
		args := []string{}
		if a.Thread != "" {
			args = append(args, "threads", "continue", a.Thread)
		}
		args = append(args, "--execute", "--stream-json", "--orb-execute", "--mode", mode, "--no-archive-after-execute", "--log-file", "/dev/null")
		if a.Thread == "" {
			args = append(args, "--project", j.Project, "--title", launchTitle(j, mode), "--visibility", j.Visibility, "--label", "quince")
		}
		return c.execute(ctx, key, mode, args, a.Prompt, a.Thread, onThread, onUsage)
	})
}

// ReviewAttempt starts a review when Thread is empty, otherwise it continues it.
type ReviewAttempt struct {
	Thread, Prompt   string
	TransientRetries int
	Repair           bool
}

// ReviewWithRetries continues a known thread after a terminal transient error
// or, once, to resend invalid JSON. Both runners validate the stream identity.
func ReviewWithRetries(ctx context.Context, text string, run func(ReviewAttempt) (answer, id string, err error)) (string, error) {
	a := ReviewAttempt{Prompt: text}
	var invalidAnswer string
	for attempt := 0; attempt < 3; attempt++ {
		result, id, err := run(a)
		if a.Repair && err != nil && ctx.Err() == nil {
			// The review itself completed: a failed resend fails it as
			// invalid JSON, as before, rather than leaving it unknown.
			return invalidAnswer, nil
		}
		if err == nil {
			_, invalid := ParseResult(result)
			if invalid == nil || a.Repair || attempt == 2 || id == "" {
				return result, nil
			}
			a.Repair, a.Thread, invalidAnswer = true, id, result
			a.Prompt = "Your final answer was not valid review JSON (" + invalid.Error() + "). Do not review again. Return only the final review JSON in the required schema, with no other text."
			continue
		}
		if !errors.Is(err, errTransient) || id == "" || attempt == 2 {
			return "", err
		}
		a.TransientRetries++
		a.Thread = id
		a.Prompt = "Complete the review if necessary, then return only final review JSON in the required schema."
		if err := sleep(ctx, []time.Duration{5 * time.Second, 20 * time.Second}[attempt]); err != nil {
			return "", err
		}
	}
	return "", errAmbiguous
}

func (c CLI) execute(ctx context.Context, key, mode string, args []string, prompt, expected string, onThread func(string) error, onUsage func(string, StreamUsage)) (string, string, error) {
	processCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd, cleanup, err := c.command(processCtx, key, args...)
	if err != nil {
		return "", "", err
	}
	defer cleanup()
	cmd.Stdin = strings.NewReader(prompt)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return "", "", err
	}
	if err := cmd.Start(); err != nil {
		return "", "", errors.New("could not start Amp CLI")
	}
	var result, thread string
	var usage StreamUsage
	var outcome error = errAmbiguous
	initialized, finished := false, false
	scanner := bufio.NewScanner(out)
	scanner.Buffer(make([]byte, 4096), 2<<20)
	for scanner.Scan() {
		var message struct {
			Type, Subtype string
			SessionID     string `json:"session_id"`
			Mode          string `json:"agent_mode"`
			IsError       bool   `json:"is_error"`
			Result, Error string
			NumTurns      int64 `json:"num_turns"`
			Message       struct {
				Usage struct {
					Input         int64 `json:"input_tokens"`
					CacheCreation int64 `json:"cache_creation_input_tokens"`
					CacheRead     int64 `json:"cache_read_input_tokens"`
					Output        int64 `json:"output_tokens"`
				}
			}
		}
		if json.Unmarshal(scanner.Bytes(), &message) != nil {
			break
		}
		switch message.Type {
		case "system":
			if message.Subtype != "init" {
				continue
			}
			if !threadPattern.MatchString(message.SessionID) {
				finished = true
				break
			}
			thread = message.SessionID
			// Record even an unexpected continuation or duplicate-init thread:
			// it may exist remotely despite violating this stream's contract.
			if err := onThread(thread); err != nil {
				outcome = errors.Join(errAmbiguous, errors.New("could not persist Amp thread"))
				finished = true
				break
			}
			if initialized || expected != "" && thread != expected {
				finished = true
				break
			}
			if message.Mode != mode {
				outcome = errors.Join(errAmbiguous, errors.New("Amp mode mismatch: expected "+mode))
				finished = true
				break
			}
			initialized = true
		case "assistant":
			if initialized && message.SessionID == thread {
				u := message.Message.Usage
				usage.InputTokens += u.Input + u.CacheCreation + u.CacheRead
				usage.OutputTokens += u.Output
			}
		case "result":
			if !initialized || message.SessionID != thread {
				finished = true
				break
			}
			finished = true
			usage.Turns = message.NumTurns
			if !message.IsError {
				result = message.Result
				outcome = nil
			} else {
				outcome = TerminalError(message.Error)
			}
		}
		if finished {
			break
		}
	}
	// SIGTERM mirrors SDK cancellation; allow it to notify the remote actor,
	// then reap the child. A deadline never turns a late result into success.
	cancel()
	_ = cmd.Wait()
	if initialized && usage != (StreamUsage{}) {
		onUsage(thread, usage)
	}
	if ctx.Err() != nil {
		if errors.Is(outcome, errAmbiguous) {
			return "", thread, errors.Join(errAmbiguous, ctx.Err())
		}
		// A validated terminal result confirms the actor stopped, even if
		// cancellation raced with it. Never publish that late result.
		return "", thread, ctx.Err()
	}
	return result, thread, outcome
}

// TerminalError classifies a failed Amp result without exposing provider text.
func TerminalError(message string) error {
	if regexp.MustCompile(`(?i)user cancel(?:l)?ed|cancel(?:l)?ed by (?:the )?user`).MatchString(message) {
		return errCancelled
	}
	if regexp.MustCompile(`(?i)websocket closed|HTTP (408|429|5\d\d)|overload|temporar(?:y|ily) unavailable`).MatchString(message) {
		return errTransient
	}
	return errors.New("Amp review failed; inspect the linked thread")
}

// ValidThreadID reports whether id identifies an Amp thread.
func ValidThreadID(id string) bool { return threadPattern.MatchString(id) }

type boundedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.Len() {
		return 0, errors.New("Amp output limit exceeded")
	}
	return b.Buffer.Write(p)
}

func (c CLI) Archive(ctx context.Context, key, id string) error {
	if !threadPattern.MatchString(id) {
		return errors.New("invalid thread ID")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd, cleanup, err := c.command(ctx, key, "threads", "archive", id, "--log-file", "/dev/null")
	if err != nil {
		return err
	}
	defer cleanup()
	reader, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return errors.New("could not start Amp archival")
	}
	scanner := bufio.NewScanner(io.LimitReader(reader, 65536))
	confirmed := false
	for scanner.Scan() {
		if strings.Contains(scanner.Text(), "Thread archived successfully") {
			confirmed = true
			cancel()
			break
		}
	}
	err = cmd.Wait()
	if confirmed || err == nil {
		return nil
	}
	return errors.New("Amp thread archival unavailable")
}

func (c CLI) Project(ctx context.Context, key, project string) error {
	if !validRepository(project) {
		return errors.New("invalid Amp project")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd, cleanup, err := c.command(ctx, key, "projects", "get", project, "--json", "--log-file", "/dev/null")
	if err != nil {
		return err
	}
	defer cleanup()
	cmd.Stdout = io.Discard
	return cmd.Run()
}

// Projects indexes only primary GitHub checkouts. Secondary remotes and
// similarly named projects aren't evidence of a repository match.
func (c CLI) Projects(ctx context.Context, key string) (map[string][]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd, cleanup, err := c.command(ctx, key, "projects", "list", "--json", "--log-file", "/dev/null")
	if err != nil {
		return nil, err
	}
	defer cleanup()
	output := &boundedBuffer{limit: 4 << 20}
	cmd.Stdout = output
	var projects []struct {
		Namespace, Name, RepositoryURL string
		Archived                       bool
	}
	if cmd.Run() != nil || json.Unmarshal(output.Bytes(), &projects) != nil {
		return nil, errors.New("could not list Amp projects; check the service account key and project access")
	}
	matches := make(map[string][]string)
	for _, p := range projects {
		project := p.Namespace + "/" + p.Name
		if p.Archived || !validRepository(project) {
			continue
		}
		url := strings.ToLower(strings.TrimSpace(p.RepositoryURL))
		for _, prefix := range []string{"https://github.com/", "git@github.com:", "ssh://git@github.com/", "ssh://git@ssh.github.com:443/"} {
			if repo, ok := strings.CutPrefix(url, prefix); ok {
				repo = strings.TrimSuffix(strings.TrimSuffix(repo, "/"), ".git")
				if validRepository(repo) {
					matches[repo] = append(matches[repo], project)
				}
				break
			}
		}
	}
	for repo, projects := range matches {
		slices.Sort(projects)
		matches[repo] = slices.Compact(projects)
	}
	return matches, nil
}

func (c CLI) Launched(ctx context.Context, key string, titles []string, since time.Time) ([]listedThread, bool, error) {
	// The list is newest first. Page until a thread updated before since, or
	// the end of the list, shows no newer thread is missing.
	const limit, pages = 100, 10
	var found []listedThread
	var last time.Time
	for page := 0; page < pages; page++ {
		threads, err := c.threads(ctx, key, limit, page*limit)
		if err != nil {
			return nil, false, err
		}
		for _, t := range threads {
			if !last.IsZero() && t.Updated.After(last) {
				return nil, false, errors.New("Amp thread list is not newest first")
			}
			last = t.Updated
			if t.Updated.Before(since) {
				return c.recheck(ctx, key, titles, since, found, page)
			}
			found = matchLaunched(found, t, titles, since)
		}
		if len(threads) < limit {
			return c.recheck(ctx, key, titles, since, found, page)
		}
	}
	return found, false, nil
}

// recheck rereads the first page after a multi-page scan: a thread updated
// during the scan moves to the top and could have been skipped.
func (c CLI) recheck(ctx context.Context, key string, titles []string, since time.Time, found []listedThread, page int) ([]listedThread, bool, error) {
	if page == 0 {
		return found, true, nil
	}
	threads, err := c.threads(ctx, key, 100, 0)
	if err != nil {
		return nil, false, err
	}
	for _, t := range threads {
		found = matchLaunched(found, t, titles, since)
	}
	return found, true, nil
}

func matchLaunched(found []listedThread, t listedThread, titles []string, since time.Time) []listedThread {
	if t.Updated.Before(since) || !slices.Contains(titles, t.Title) || !threadPattern.MatchString(t.ID) || slices.ContainsFunc(found, func(f listedThread) bool { return f.ID == t.ID }) {
		return found
	}
	return append(found, t)
}

type listedThread struct {
	ID, Title string
	Updated   time.Time
}

func (c CLI) threads(ctx context.Context, key string, limit, offset int) ([]listedThread, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd, cleanup, err := c.command(ctx, key, "threads", "list", "--json", "--include-archived", "--limit", strconv.Itoa(limit), "--offset", strconv.Itoa(offset), "--log-file", "/dev/null")
	if err != nil {
		return nil, err
	}
	defer cleanup()
	output := &boundedBuffer{limit: 4 << 20}
	cmd.Stdout = output
	if cmd.Run() != nil {
		return nil, errors.New("Amp thread list unavailable")
	}
	var threads []listedThread
	if err := json.Unmarshal(output.Bytes(), &threads); err != nil {
		return nil, errors.New("invalid Amp thread list")
	}
	return threads, nil
}

func (c CLI) Usage(ctx context.Context, key, id string) (*Usage, error) {
	if !threadPattern.MatchString(id) {
		return nil, errors.New("invalid thread ID")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd, cleanup, err := c.command(ctx, key, "threads", "usage", "--details", id, "--log-file", "/dev/null")
	if err != nil {
		return nil, err
	}
	defer cleanup()
	output := &boundedBuffer{limit: 4 << 20}
	cmd.Stdout = output
	if cmd.Run() != nil {
		return nil, errors.New("Amp usage unavailable")
	}
	return parseUsage(output.String())
}

func (c CLI) Stopped(ctx context.Context, key, id string) (bool, error) {
	export, err := c.export(ctx, key, id)
	if err != nil {
		return false, err
	}
	return parseStopped(export)
}

func (c CLI) Answer(ctx context.Context, key, id string) (string, error) {
	export, err := c.export(ctx, key, id)
	if err != nil {
		return "", err
	}
	return parseAnswer(export)
}

func (c CLI) export(ctx context.Context, key, id string) ([]byte, error) {
	if !threadPattern.MatchString(id) {
		return nil, errors.New("invalid thread ID")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd, cleanup, err := c.command(ctx, key, "threads", "export", id, "--log-file", "/dev/null")
	if err != nil {
		return nil, err
	}
	defer cleanup()
	output := &boundedBuffer{limit: 32 << 20}
	cmd.Stdout = output
	if cmd.Run() != nil {
		return nil, errors.New("Amp thread state unavailable")
	}
	return output.Bytes(), nil
}

// parseAnswer returns the text of the thread's last message when it is a
// completed assistant turn, and "" when the thread ended any other way.
func parseAnswer(export []byte) (string, error) {
	var thread struct {
		Messages []struct {
			Role  string
			State struct {
				Type       string
				StopReason string `json:"stopReason"`
			}
			Content []struct{ Type, Text string }
		}
	}
	if err := json.Unmarshal(export, &thread); err != nil {
		return "", errors.New("Amp thread export unreadable")
	}
	if len(thread.Messages) == 0 {
		return "", nil
	}
	m := thread.Messages[len(thread.Messages)-1]
	if m.Role != "assistant" || m.State.Type != "complete" || m.State.StopReason != "end_turn" {
		return "", nil
	}
	var text strings.Builder
	for _, block := range m.Content {
		if block.Type == "text" {
			text.WriteString(block.Text)
		}
	}
	return text.String(), nil
}

// Amp reports a thread "working" from the moment its message is posted,
// including while its orb boots, and "idle" once its executor stops. A CLI
// detached by SIGTERM leaves the thread working remotely until it finishes.
func parseStopped(export []byte) (bool, error) {
	var thread struct {
		Meta struct {
			LastKnownAgentState struct{ State string } `json:"lastKnownAgentState"`
		}
	}
	if err := json.Unmarshal(export, &thread); err != nil {
		return false, errors.New("Amp thread export unreadable")
	}
	return thread.Meta.LastKnownAgentState.State == "idle", nil
}

func parseUsage(text string) (*Usage, error) {
	value := func(pattern string) (float64, bool) {
		match := regexp.MustCompile(pattern).FindStringSubmatch(text)
		if match == nil {
			return 0, false
		}
		n, err := strconv.ParseFloat(strings.ReplaceAll(match[1], ",", ""), 64)
		return n, err == nil
	}
	cost, c := value(`(?m)^Cost: \$([\d,]+(?:\.\d+)?)$`)
	input, i := value(`(?m)^Input tokens: ([\d,]+)`)
	output, o := value(`(?m)^Output tokens: ([\d,]+)`)
	requests, r := value(`(?m)^Requests: ([\d,]+)$`)
	if !c || !i || !o || !r {
		return nil, errors.New("Amp did not report cost and token counts")
	}
	u := &Usage{CostUSD: cost, InputTokens: int64(input), OutputTokens: int64(output), Requests: int64(requests), SubscriptionUsed: strings.Contains(text, "subscription was used for some inference")}
	if estimate, ok := value(`(?m)^Est\. list price: \$([\d,]+(?:\.\d+)?)$`); ok {
		u.ProviderEstimateUSD = &estimate
	} else if !strings.Contains(text, "Est. list price: N/A") {
		// Older CLI versions report only per-model estimates. All rows must
		// have an estimate; missing/N/A rows must not become a partial total.
		column, rows, total := -1, 0, 0.0
		for _, line := range strings.Split(text, "\n") {
			cells := strings.Split(strings.TrimSpace(line), "|")
			if column < 0 {
				for i, cell := range cells {
					if strings.TrimSpace(cell) == "Est. list price" {
						column = i
					}
				}
				continue
			}
			if len(cells) <= column {
				break
			}
			cell := strings.TrimSpace(cells[column])
			if strings.Contains(cell, "---") {
				continue
			}
			if !strings.HasPrefix(cell, "$") {
				return u, nil
			}
			n, err := strconv.ParseFloat(strings.ReplaceAll(cell[1:], ",", ""), 64)
			if err != nil || n < 0 || math.IsNaN(n) || math.IsInf(n, 0) {
				return u, nil
			}
			total += n
			rows++
		}
		if rows > 0 {
			u.ProviderEstimateUSD = &total
		}
	}
	return u, nil
}

func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
