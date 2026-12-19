package reviews

import (
	"bytes"
	"encoding/base64"
	"path/filepath"
	"testing"

	"ampcode.com/lox/quince/internal/store"
	"golang.org/x/sync/semaphore"
)

// A redelivered webhook must not run a second check after a change of keys.
// A queued manual rerun on the same head, however, must still run exactly once.
func TestCutover(t *testing.T) {
	ctx := t.Context()
	f, gh := newGitHub(t)
	slots := semaphore.NewWeighted(3)
	s, src, _, _ := fixtureService(t, "owner", &fakeAmp{}, gh, slots)
	a := fixtureApp(t, "lox")
	if err := s.Save(ctx, a); err != nil {
		t.Fatal(err)
	}
	p := fixturePull("lox/repo", 44)
	f.pulls["lox/repo"] = p
	send := func(s *Service) {
		t.Helper()
		if got := deliver(t, s, a, p, "original", "pull_request", "opened", nil); got != 202 {
			t.Fatal(got)
		}
	}
	send(s)
	if err := s.Step(ctx); err != nil {
		t.Fatal(err)
	}
	first := history(t, s)[0]
	if first.CheckID == 0 || first.Status != "succeeded" {
		t.Fatal("fixture did not publish")
	}
	if err := s.Rerun(ctx, first.ID, "manual", false); err != nil {
		t.Fatal(err)
	}
	dst, err := store.Open(filepath.Join(t.TempDir(), "reviews.db"), base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if err = dst.CopyReviews(ctx, src, store.ExtractReviews); err != nil {
		t.Fatal(err)
	}
	next, err := New(ctx, "owner", dst, &fakeAmp{}, gh, slots)
	if err != nil {
		t.Fatal(err)
	}
	send(next)
	if err = next.Step(ctx); err != nil {
		t.Fatal(err)
	}
	send(next)
	jobs := history(t, next)
	if len(jobs) != 2 || jobs[0].Status != "succeeded" || jobs[0].CheckID == first.CheckID || jobs[1].CheckID != first.CheckID || jobs[1].Threads[0].Usage.CostUSD != 0.23 || len(f.checks) != 2 {
		t.Fatal("check identity, usage or deduplication lost")
	}
	t.Logf("original check %d, queued rerun %d, %d checks after two redeliveries", first.CheckID, jobs[0].CheckID, len(f.checks))
}
