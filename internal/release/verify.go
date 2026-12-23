package release

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"

	"ampcode.com/lox/quince/internal/reviews"
)

var commitID = regexp.MustCompile(`^[0-9a-f]{40}$`)

func git(args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"--no-replace-objects"}, args...)...)
	cmd.Env = []string{"GIT_NO_LAZY_FETCH=1", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s failed; check the revision and fetch full history", args[0])
	}
	return strings.TrimSpace(string(out)), nil
}

func resolve(ref string) (string, error) {
	sha, err := git("rev-parse", "--verify", "--end-of-options", ref+"^{commit}")
	if err != nil || !commitID.MatchString(sha) {
		return "", fmt.Errorf("cannot resolve commit %q", ref)
	}
	return sha, nil
}

type coverage struct {
	RepositoryID int64                  `json:"repositoryId"`
	From         string                 `json:"from"`
	To           string                 `json:"to"`
	FailOn       string                 `json:"failOn"`
	Pushes       []reviews.PushEvidence `json:"pushes"`
}

func (c coverage) check(key ed25519.PublicKey, out io.Writer) error {
	if len(c.Pushes) == 0 || len(c.Pushes) > 256 {
		return errors.New("expected 1 to 256 pushes")
	}
	cursor := c.From
	tree, err := git("rev-parse", "--verify", cursor+"^{tree}")
	if err != nil {
		return err
	}
	var direct, prs, reused, unchanged int
	var problems []error
	for i, e := range c.Pushes {
		p, src, err := e.Verify(key, c.RepositoryID, c.FailOn)
		if err != nil {
			return fmt.Errorf("push %d: %w", i+1, err)
		}
		if p.BaseCommit != cursor || p.BaseTree != tree {
			return fmt.Errorf("coverage gap or wrong base tree at %s", cursor)
		}
		if _, err := git("merge-base", "--is-ancestor", cursor, p.HeadCommit); err != nil {
			return fmt.Errorf("cannot prove ancestry %s..%s: %w", cursor, p.HeadCommit, err)
		}
		tree, err = git("rev-parse", "--verify", p.HeadCommit+"^{tree}")
		if err != nil {
			return err
		}
		if tree != p.HeadTree || (p.Claim == "no-change") != (p.BaseTree == tree) {
			return fmt.Errorf("snapshot mismatch at %s", p.HeadCommit)
		}
		origin := "hosted push"
		switch {
		case p.Claim == "no-change":
			origin = "unchanged (no reviewer)"
			unchanged++
		case src.Claim == "local-submission":
			origin = "local submission"
			problems = append(problems, fmt.Errorf("%s: local report is not an independent review", p.HeadCommit))
		case p.Claim == "coverage" && src.PullRequest > 0:
			prs++
			origin = fmt.Sprintf("reused PR #%d", src.PullRequest)
		case p.Claim == "coverage":
			reused++
			origin = "reused hosted push"
		default:
			direct++
		}
		fmt.Fprintf(out, "%.12s..%.12s  %s  %s  %s\n", cursor, p.HeadCommit, origin, p.Verdict, src.ID)
		if p.Verdict != "success" && p.Verdict != "neutral" {
			problems = append(problems, fmt.Errorf("%s: blocking or unknown verdict", p.HeadCommit))
		}
		if p.Omitted != 0 || (p.Claim != "no-change" && !src.Reusable) {
			problems = append(problems, fmt.Errorf("%s: incomplete review", p.HeadCommit))
		}
		cursor = p.HeadCommit
	}
	if cursor != c.To {
		return fmt.Errorf("coverage ends at %s, expected %s", cursor, c.To)
	}
	if err := errors.Join(problems...); err != nil {
		return err
	}
	fmt.Fprintf(out, "Pushes covered: %d (%d direct, %d from PRs, %d reused pushes, %d unchanged); fail on %s\n", len(c.Pushes), direct, prs, reused, unchanged, c.FailOn)
	return nil
}
