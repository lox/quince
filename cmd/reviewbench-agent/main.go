// Command reviewbench-agent runs the production Amp review (quince mode,
// optionally with the production second reviewer as quince-pair, embedded
// methodology, result validation and changed-line anchoring) on one
// ReviewBench pull request, per its agent contract:
// https://github.com/review-bench/ReviewBench/blob/main/AGENT_CONTRACT.md
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"ampcode.com/lox/quince/internal/reviews"
)

type finding struct {
	File      string `json:"file"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
	Message   string `json:"message"`
	Producer  string `json:"producer"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "agent:", err)
		os.Exit(1)
	}
}

func run() (err error) {
	env := func(name string) string { return os.Getenv(name) }
	for _, name := range []string{"RB_NWO", "RB_PR_NUMBER", "RB_BASE", "RB_HEAD", "RB_OUT", "AMP_API_KEY"} {
		if env(name) == "" {
			return fmt.Errorf("missing %s", name)
		}
	}
	number, err := strconv.Atoi(env("RB_PR_NUMBER"))
	if err != nil {
		return errors.New("invalid RB_PR_NUMBER")
	}
	agent := cmp(env("RB_AGENT"), "amp-review")
	repo := cmp(env("RB_REPO"), "/work/repo")
	failOn := cmp(env("RB_CONFIG_FAIL_ON"), "high")
	// quince is the first reviewer alone; quince-pair adds the
	// production second reviewer.
	variant := cmp(env("RB_CONFIG_MODE"), "quince")
	if variant != "quince" && variant != "quince-pair" {
		return fmt.Errorf("unknown mode %q", variant)
	}

	var pr struct {
		Title, Body string
		Contributor *reviews.Contributor
	}
	if b, err := os.ReadFile(cmp(env("RB_PR_JSON"), "/work/pr/pr.json")); err == nil {
		_ = json.Unmarshal(b, &pr)
	}
	diff, err := os.ReadFile(cmp(env("RB_DIFF"), "/work/pr/diff.patch"))
	if err != nil {
		return err
	}
	text := reviews.LocalPrompt(fmt.Sprintf("%s#%d", env("RB_NWO"), number), env("RB_BASE"), env("RB_HEAD"), reviews.Context{Title: pr.Title, Body: pr.Body}, failOn)
	// Only enriched, offline replays opt into the contributor experiment.
	if c := pr.Contributor; c != nil {
		switch c.Association {
		case "COLLABORATOR", "CONTRIBUTOR", "FIRST_TIMER", "FIRST_TIME_CONTRIBUTOR", "MANNEQUIN", "MEMBER", "NONE", "OWNER":
		default:
			c.Association = "unknown"
		}
		if c.Source != "fork" && c.Source != "same_repository" {
			c.Source = "unknown"
		}
		text = fmt.Sprintf("GitHub author association: %q; PR source: %s. Apply the same scrutiny and evidence standard regardless of contributor. Neither fact establishes intent, a defect or its severity.\n", c.Association, c.Source) + text
	}

	// The ReviewBench run reports which labels never appear in our output.
	fmt.Fprintf(os.Stderr, "agent: mode=%s fail-on=%s\n", variant, failOn)
	// job ends at the container's limit (ReviewBench's default, like
	// production's job timeout, is 30 minutes); the review stops earlier to
	// write output.
	limit, timeout := 30*time.Minute, 28*time.Minute
	if s, err := strconv.Atoi(env("RB_TIMEOUT_SECONDS")); err == nil && s > 120 {
		limit = time.Duration(s) * time.Second
		timeout = limit - time.Minute
	}
	job, cancelJob := context.WithTimeout(context.Background(), limit)
	defer cancelJob()
	ctx, cancel := context.WithTimeout(job, timeout)
	defer cancel()
	home, err := os.MkdirTemp("", "amp-home-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(home)
	settings := map[string]any{"amp.dangerouslyAllowAll": true}
	if proxy := cmp(env("HTTPS_PROXY"), env("https_proxy")); proxy != "" {
		settings["amp.proxy"] = proxy
	}
	settingsFile := filepath.Join(home, "settings.json")
	config, _ := json.Marshal(settings)
	if err := os.WriteFile(settingsFile, config, 0o600); err != nil {
		return err
	}
	capture := env("RB_CAPTURE_CANDIDATES") == "1"
	candidatePath := filepath.Join(filepath.Dir(env("RB_OUT")), "candidates.json")
	if capture && filepath.Clean(env("RB_OUT")) == candidatePath {
		return fmt.Errorf("RB_OUT conflicts with candidate capture at %s", candidatePath)
	}
	candidates := []finding{}
	// review runs one reviewer with production's retries, archives its
	// thread, and returns its validated result anchored to changed lines.
	changed := changedLines(string(diff))
	review := func(ctx context.Context, mode string) (reviews.Result, int, error) {
		var thread string
		var last reviews.ReviewAttempt
		out, err := reviews.ReviewWithRetries(ctx, text, func(a reviews.ReviewAttempt) (string, string, error) {
			last = a
			result, id, err := execute(ctx, repo, settingsFile, mode, a)
			if thread == "" {
				thread = id
			}
			return result, id, err
		})
		// Success means a valid answer: a repair can return invalid JSON
		// without an error.
		var result reviews.Result
		if err == nil {
			result, err = reviews.ParseResult(out)
		}
		fmt.Fprintf(os.Stderr, "agent: %s retries transient=%d repair=%t success=%t\n", mode, last.TransientRetries, last.Repair, err == nil)
		if thread != "" {
			archiveCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			if exec.CommandContext(archiveCtx, "amp", "threads", "archive", thread, "--settings-file", settingsFile, "--log-file", "/dev/null").Run() != nil {
				fmt.Fprintln(os.Stderr, "agent: could not archive review thread")
			}
			stop()
		}
		if err != nil {
			return reviews.Result{}, 0, err
		}
		result, omitted := reviews.Anchor(result, changed)
		if capture {
			candidates = appendFindings(candidates, result, mode)
		}
		return result, omitted, nil
	}
	first, omitted, err := review(ctx, reviews.ReviewMode)
	if err != nil {
		return err
	}
	result := first.Single()
	// quince-pair is production's pair: the second reviewer runs only when
	// the first finds two or more high issues and production would still
	// have time to run it, it stops when production's would, and a failed
	// second review leaves the first unchanged.
	if variant == "quince-pair" && reviews.Escalate(first) {
		// Time it against the job, as production does; ctx still stops the
		// second reviewer in time to write output.
		deadline, ok := reviews.EscalationDeadline(job)
		var second reviews.Result
		err := errors.New("too late to start")
		if ok {
			secondCtx, stop := context.WithDeadline(ctx, deadline)
			second, _, err = review(secondCtx, reviews.EscalationMode)
			stop()
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "agent: second reviewer failed, keeping the first review: %v\n", err)
		} else {
			var added int
			result, added = reviews.Merge(first, second)
			fmt.Fprintf(os.Stderr, "agent: second reviewer added %d finding(s)\n", added)
		}
	}

	write := func(path string, findings []finding) error {
		b, err := json.MarshalIndent(map[string]any{
			"pr":       map[string]any{"repo": "https://github.com/" + env("RB_NWO"), "pr_number": number, "base": env("RB_BASE"), "head": env("RB_HEAD")},
			"agent":    agent,
			"findings": findings,
		}, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(path, b, 0o644)
	}
	findings := appendFindings([]finding{}, result, agent)
	if err := write(env("RB_OUT"), findings); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "agent: %d finding(s), %d omitted off changed lines\n", len(findings), omitted)
	if capture {
		// try-agent.sh skips copying published findings on a nonzero exit.
		if err := write(candidatePath, candidates); err != nil {
			fmt.Fprintf(os.Stderr, "agent: candidate capture failed: %v\n", err)
		}
	}
	return nil
}

func appendFindings(findings []finding, result reviews.Result, producer string) []finding {
	for _, f := range result.Findings {
		findings = append(findings, finding{File: f.Path, StartLine: f.StartLine, EndLine: f.EndLine, Producer: producer,
			Message: fmt.Sprintf("[%s] %s: %s Suggested fix: %s", f.Severity, f.Title, f.Message, f.Suggestion)})
	}
	return findings
}

// shutdownGrace is how long the CLI may keep running after its terminal result.
const shutdownGrace = 10 * time.Second

// execute runs the Amp CLI locally in the checkout: the benchmark container is
// the sandbox, and it has no GitHub access an orb could clone from.
func execute(ctx context.Context, repo, settingsFile, mode string, a reviews.ReviewAttempt) (string, string, error) {
	// The image installs the pinned mode plugin in /root/.config/amp/plugins.
	var args []string
	if a.Thread != "" {
		args = append(args, "threads", "continue", a.Thread)
	}
	args = append(args, "--execute", "--stream-json", "--mode", mode, "--visibility", "private", "--no-archive-after-execute",
		"--settings-file", settingsFile, "--log-file", cmp(os.Getenv("RB_AMP_LOG_FILE"), "/dev/null"), "--no-ide", "--plugin-ready-timeout", "30")
	cmd := exec.CommandContext(ctx, "amp", args...)
	// The CLI's plugin runtime inherits stdout and can outlive amp, keeping
	// the pipe open; WaitDelay closes it after a timeout, as the gateway does.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 10 * time.Second
	cmd.Dir = repo
	cmd.Env = append(os.Environ(), "NO_COLOR=1")
	cmd.Stdin = strings.NewReader(a.Prompt)
	// Keep provider diagnostics out of the worker's retry and usage records.
	cmd.Stderr = io.Discard
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", "", err
	}
	if err := cmd.Start(); err != nil {
		return "", "", fmt.Errorf("could not start Amp CLI: %w", err)
	}
	// At the deadline, close the pipe too: WaitDelay closes it only while
	// another copy (stdin or stderr) is still running, so a plugin child that
	// holds just stdout would keep the reader below from reaching Wait.
	defer context.AfterFunc(ctx, func() { _ = stdout.Close() })()
	var result, thread string
	var done *time.Timer // set once a terminal result arrives
	defer func() {
		if done != nil {
			done.Stop()
		}
	}()
	outcome := errors.New("Amp stream ended without a result")
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 4096), 8<<20)
	for scanner.Scan() {
		if done != nil {
			continue // Ignore shutdown events after the first terminal result.
		}
		var m struct {
			Type, Subtype, Result, Error string
			SessionID                    string `json:"session_id"`
			IsError                      bool   `json:"is_error"`
		}
		if json.Unmarshal(scanner.Bytes(), &m) != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return "", thread, errors.New("malformed Amp stream")
		}
		switch {
		case m.Type == "system" && m.Subtype == "init":
			if thread != "" || !reviews.ValidThreadID(m.SessionID) || a.Thread != "" && a.Thread != m.SessionID {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				return "", thread, errors.New("unexpected Amp thread")
			}
			thread = m.SessionID
			// Locally executed plugin modes report their base mode here
			// ("medium"), so check the plugin mode the thread recorded.
			got, err := threadMode(ctx, m.SessionID, settingsFile)
			fmt.Fprintf(os.Stderr, "agent: thread %s mode=%s\n", m.SessionID, got)
			if err != nil || got != mode {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				return "", thread, fmt.Errorf("Amp mode mismatch: got %q, want %s: %v", got, mode, err)
			}
		case m.Type == "result" && ctx.Err() != nil:
			outcome = ctx.Err()
		case m.Type == "result" && (thread == "" || m.SessionID != thread):
			outcome = errors.New("unverified Amp result thread")
		case m.Type == "result" && m.IsError:
			outcome = reviews.TerminalError(m.Error)
		case m.Type == "result":
			result, outcome = m.Result, nil
		}
		// After the terminal result, give the CLI a short grace period to
		// exit, then stop it and close the pipe, so neither it nor a plugin
		// child that inherited stdout holds the review until its deadline.
		if m.Type == "result" {
			done = time.AfterFunc(shutdownGrace, func() {
				_ = cmd.Process.Signal(syscall.SIGTERM)
				_ = stdout.Close()
				// WaitDelay does not start on a signal sent here, so kill a
				// CLI that ignores SIGTERM rather than wait for the deadline.
				time.AfterFunc(shutdownGrace, func() { _ = cmd.Process.Kill() })
			})
		}
	}
	err = cmd.Wait()
	if done != nil {
		// The result is complete; an exit forced by the shutdown above
		// must not discard it.
		if err != nil {
			fmt.Fprintf(os.Stderr, "agent: Amp CLI after result: %v\n", err)
		}
	} else if ctx.Err() != nil {
		return "", thread, ctx.Err()
	}
	return result, thread, outcome
}

// threadMode reads the plugin agent mode Amp recorded for the thread.
func threadMode(ctx context.Context, thread, settingsFile string) (string, error) {
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		var out []byte
		exportCtx, cancel := context.WithTimeout(ctx, 30*time.Second) // An export can hang; never block the stream reader.
		out, err = exec.CommandContext(exportCtx, "amp", "threads", "export", thread, "--settings-file", settingsFile, "--log-file", "/dev/null").Output()
		cancel()
		if err == nil {
			var t struct {
				Meta struct {
					ThreadAgent struct {
						PluginAgentModeKey string `json:"pluginAgentModeKey"`
					} `json:"threadAgent"`
				} `json:"meta"`
			}
			if err = json.Unmarshal(out, &t); err == nil && t.Meta.ThreadAgent.PluginAgentModeKey != "" {
				return t.Meta.ThreadAgent.PluginAgentModeKey, nil
			}
		}
		time.Sleep(2 * time.Second)
	}
	return "", fmt.Errorf("could not read thread mode: %v", err)
}

// changedLines maps each file in a unified diff to its added right-side lines.
func changedLines(diff string) map[string]map[int]bool {
	out := map[string]map[int]bool{}
	file, header := "", false
	var patch strings.Builder
	flush := func() {
		if file != "" {
			out[file] = reviews.ChangedLines(patch.String())
		}
		file = ""
		patch.Reset()
	}
	for _, line := range strings.Split(diff, "\n") {
		switch {
		case strings.HasPrefix(line, "diff --git "):
			flush()
			header = true
		case header && strings.HasPrefix(line, "@@"):
			header = false
			patch.WriteString(line + "\n")
		case header && strings.HasPrefix(line, "+++ "):
			if name := strings.TrimPrefix(line, "+++ "); name != "/dev/null" {
				file = strings.TrimPrefix(name, "b/")
			}
		default:
			patch.WriteString(line + "\n")
		}
	}
	flush()
	return out
}

func cmp(v, fallback string) string {
	if v != "" {
		return v
	}
	return fallback
}
