package reviews

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"ampcode.com/lox/quince/internal/store"
)

var candidateRef = regexp.MustCompile(`^quince/review/([0-9a-f]{40})/[a-zA-Z0-9-]{1,100}$`)

func pushJob(a App, repo, kind, base, head, ref string) Job {
	return Job{Repository: repo, RepositoryID: a.RepositoryID, TrunkEpoch: a.TrunkEpoch, Kind: kind, BaseSHA: base, HeadSHA: head,
		Context: Context{Title: fmt.Sprintf("%s %.8s..%.8s", kind, base, head), BaseRef: a.TrunkRef, HeadRef: ref}}
}

func (g *githubSession) branch(ctx context.Context, name string, protected bool) (string, error) {
	var b struct {
		Name      string
		Protected bool
		Commit    struct{ SHA string }
	}
	if err := g.request(ctx, "GET", "/branches/"+url.PathEscape(name), nil, &b); err != nil {
		return "", err
	}
	if b.Name != name || !shaPattern.MatchString(b.Commit.SHA) || protected && !b.Protected {
		return "", errors.New("GitHub must confirm a protected default branch and valid tip")
	}
	return b.Commit.SHA, nil
}

func (g *githubSession) protectedTip(ctx context.Context, id int64) (string, string, error) {
	var repo struct {
		ID       int64
		FullName string `json:"full_name"`
		Default  string `json:"default_branch"`
	}
	if err := g.request(ctx, "GET", "", nil, &repo); err != nil {
		return "", "", err
	}
	if repo.ID != id || !strings.EqualFold(repo.FullName, g.repo) || repo.Default == "" {
		return "", "", errors.New("could not confirm default branch identity")
	}
	tip, err := g.branch(ctx, repo.Default, true)
	return repo.Default, tip, err
}

func (g *githubSession) ancestor(ctx context.Context, base, head string) (bool, error) {
	if base == head {
		return true, nil
	}
	var comparison struct {
		Status    string
		MergeBase struct{ SHA string } `json:"merge_base_commit"`
	}
	if err := g.request(ctx, "GET", "/compare/"+base+"..."+head+"?per_page=1", nil, &comparison); err != nil {
		return false, err
	}
	return comparison.Status == "ahead" && comparison.MergeBase.SHA == base, nil
}

// A later fast-forward doesn't invalidate a frozen push. A candidate must
// still be on its own named ref, based on a real default-branch commit.
func (g *githubSession) currentPush(ctx context.Context, j Job) (bool, error) {
	ref, tip, err := g.protectedTip(ctx, j.RepositoryID)
	if err != nil || ref != j.Context.BaseRef {
		return false, err
	}
	if j.Kind == "candidate" {
		head, err := g.branch(ctx, j.Context.HeadRef, false)
		if err != nil || head != j.HeadSHA {
			return false, err
		}
		return g.ancestor(ctx, j.BaseSHA, tip)
	}
	return g.ancestor(ctx, j.HeadSHA, tip)
}

func (a App) cursorKey() string {
	return "reviews/trunk/" + a.TrunkEpoch
}

var errGap = errors.New("Trunk coverage interrupted. Disable and re-enable trunk reviews to start from the current protected tip.")

// Called under the same lock as admission. A reset is not an ordinary diff.
func (s *Service) markGap(ctx context.Context, a App, repo, head, delivery string) error {
	start, err := s.cursor(ctx, a)
	if errors.Is(err, errGap) {
		return nil
	}
	if err != nil {
		return err
	}
	if !shaPattern.MatchString(head) {
		return errors.New("invalid reset head")
	}
	j := pushJob(a, repo, "trunk", start, head, a.TrunkRef)
	j.ID, j.App, j.OwnerID, j.InstallationID, j.Binding = "gap-"+a.TrunkEpoch, a.ID, s.owner, a.InstallationID, a.binding()
	j.Event, j.Delivery, j.Status, j.Error = "push.reset", delivery, store.ReviewFailed, errGap.Error()
	j.Created, j.Completed = time.Now().UnixNano(), time.Now().Unix()
	j.Context.Title = "Trunk coverage interrupted"
	return s.store.InsertReview(ctx, j.record(), nil)
}

func (s *Service) cursor(ctx context.Context, a App) (string, error) {
	// The history entry is the stop marker. A crash cannot separate them.
	if _, err := s.store.Review(ctx, "gap-"+a.TrunkEpoch); err == nil {
		return "", errGap
	} else if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	b, err := s.store.LoadToken(ctx, a.cursorKey())
	if err != nil {
		return "", err
	}
	if b == nil {
		return a.TrunkStart, nil
	}
	if !shaPattern.Match(b) {
		return "", errGap
	}
	return string(b), nil
}

// Walk back from the live tip through frozen ranges. For B..C delivered
// before A..B, fill only A..B. Never infer a pass from the current tip.
func (s *Service) reconcileTrunk(ctx context.Context, gh *githubSession, a App) bool {
	ref, tip, err := gh.protectedTip(ctx, a.RepositoryID)
	if err != nil || ref != a.TrunkRef {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.config.resolve(a.ID, a.InstallationID, gh.repo)
	if !ok || current.binding() != a.binding() {
		return false
	}
	start, err := s.cursor(ctx, a)
	if err != nil || tip == start {
		return false
	}
	// This cursor tracks delivery, not verdicts. Never bill again for a
	// failed or cancelled range: leave it in history for manual retry.
	for range store.ReviewCapacity {
		j := pushJob(a, gh.repo, "trunk", start, tip, ref)
		rows, err := s.decodeAll(s.store.PullReviews(ctx, a.ID, j.pullKey(), "", 1))
		if err != nil {
			return false
		}
		if len(rows) == 0 {
			break
		}
		switch rows[0].Status {
		case store.ReviewSucceeded, store.ReviewFailed, store.ReviewCancelled:
		default:
			return false // An aggregate would overlap work still in flight.
		}
		start = rows[0].HeadSHA
		if err := s.store.SaveToken(ctx, a.cursorKey(), []byte(start)); err != nil || start == tip {
			return false
		}
	}
	head := tip
	for range store.ReviewCapacity + 1 {
		j := pushJob(a, gh.repo, "trunk", start, head, ref)
		rows, err := s.decodeAll(s.store.HeadReviews(ctx, a.ID, j.headKey(), 1))
		if err != nil {
			return false
		}
		if len(rows) == 0 {
			j.Event, j.Delivery = "reconcile.trunk", "trunk:"+hash([]string{j.pullKey(), j.HeadSHA})
			j.Context.Title = "Recovered aggregate: " + j.Context.Title
			return s.enqueue(ctx, a, j) == nil
		}
		head = rows[0].BaseSHA
		if head == start {
			return false
		}
	}
	return false
}

func (s *Service) verifyPush(ctx context.Context, gh *githubSession, a App, j Job) error {
	if _, err := s.cursor(ctx, a); err != nil {
		return err
	}
	ok, err := gh.currentPush(ctx, j)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("push no longer belongs to the approved branch")
	}
	if ok, err = gh.ancestor(ctx, a.TrunkStart, j.BaseSHA); err != nil {
		return err
	}
	if !ok {
		return errors.New("push predates the approved trunk baseline")
	}
	return nil
}
