package reviews

import (
	"net/http"
	"testing"

	"golang.org/x/sync/semaphore"
)

func TestUnmappedRepositoriesAwaitApproval(t *testing.T) {
	f, gh := newGitHub(t)
	s, st, _, _ := fixtureService(t, "admin", &fakeAmp{}, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	a.Projects = map[string]string{} // The installation is approved; no repository is.
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	p := fixturePull("lox/repo", 44)
	if code := deliver(t, s, a, p, "d1", "pull_request", "opened", nil); code != http.StatusForbidden || len(history(t, s)) != 0 {
		t.Fatalf("unmapped repository was accepted: %d", code)
	}
	// Unknown installations and repositories outside the installation's owner are not recorded.
	stranger := a
	stranger.InstallationID = 99
	deliver(t, s, stranger, fixturePull("lox/stranger", 45), "d2", "pull_request", "opened", nil)
	deliver(t, s, a, fixturePull("sporevm/repo", 46), "d3", "pull_request", "opened", nil)
	deliver(t, s, a, fixturePull("lox/ignored", 47), "d4", "pull_request", "opened", nil)
	pending := s.Pending("lox")
	if len(pending) != 2 || pending[0].Repository != "lox/ignored" || pending[1].Repository != "lox/repo" || pending[1].RepositoryID != 44 || pending[1].Number != p.Number || pending[1].InstallationID != 11 {
		t.Fatalf("pending: %+v", pending)
	}
	_, rev := s.Snapshot()
	if err := s.IgnorePending(t.Context(), "lox", "lox/ignored", rev); err != nil {
		t.Fatal(err)
	}
	// Both lists are persisted; an ignored repository stays hidden on new deliveries.
	s, err := New(t.Context(), "admin", st, &fakeAmp{}, gh, semaphore.NewWeighted(4))
	if err != nil {
		t.Fatal(err)
	}
	deliver(t, s, a, fixturePull("lox/ignored", 47), "d5", "pull_request", "synchronize", nil)
	if pending := s.Pending("lox"); len(pending) != 1 || pending[0].Repository != "lox/repo" {
		t.Fatalf("ignored repository returned or state was lost: %+v", pending)
	}
	approve := func() error {
		c, revision := s.Snapshot()
		in := c.Integrations["lox"]
		// A form-supplied ID must never count as verification.
		in.Installations[0].Repositories = []Repository{{ID: 999, Name: "lox/repo", Project: "work/reviewed", Enabled: true}}
		return s.SaveWorkspace(t.Context(), in, nil, revision)
	}
	_, rev = s.Snapshot()
	if err := s.IgnorePending(t.Context(), "lox", "lox/stranger", rev); err == nil {
		t.Fatal("ignored a repository that was never pending")
	}
	// A same-name repository with another ID (recreated since GitHub sent the
	// event) must not be approved in its place.
	deliver(t, s, a, p, "d6", "pull_request", "synchronize", func(m map[string]any) { m["repository"].(map[string]any)["id"] = 999 })
	if err := s.IgnorePending(t.Context(), "lox", "lox/repo", rev); err == nil {
		t.Fatal("stale ignore hid the replacement repository")
	}
	if err := approve(); err == nil || len(s.Configuration().Integrations["lox"].Installations[0].Repositories) != 0 {
		t.Fatalf("approved a recreated repository: %v", err)
	}
	deliver(t, s, a, p, "d7", "pull_request", "synchronize", nil)
	// GitHub can return the original ID under a new name after a rename.
	f.pulls["lox/repo"] = fixturePull("lox/renamed", 44)
	if err := approve(); err == nil || len(s.Pending("lox")) != 1 {
		t.Fatalf("approved a renamed repository: %v", err)
	}
	f.pulls["lox/repo"] = p
	// Even a matching lookup is stale if a signed webhook replaces the
	// pending repository while GitHub is issuing the verification token.
	f.onToken = func() bool {
		deliver(t, s, a, fixturePull("lox/repo", 77), "replacement", "pull_request", "opened", nil)
		return false
	}
	if err := approve(); err == nil {
		t.Fatal("committed an approval after the pending identity changed")
	}
	f.onToken = nil
	if pending := s.Pending("lox"); len(pending) != 1 || pending[0].RepositoryID != 77 {
		t.Fatalf("lost replacement during verification: %+v", pending)
	}
	deliver(t, s, a, p, "original", "pull_request", "synchronize", nil)
	if err := approve(); err != nil {
		t.Fatal(err)
	}
	row := s.Configuration().Integrations["lox"].Installations[0].Repositories
	if len(row) != 1 || row[0].Name != "lox/repo" || row[0].Project != "work/reviewed" || !row[0].Enabled || row[0].ID != 44 || len(s.Pending("lox")) != 0 {
		t.Fatalf("approval did not save a verified enabled row: %+v", row)
	}
	if code := deliver(t, s, a, p, "d8", "pull_request", "synchronize", nil); code != http.StatusAccepted || len(history(t, s)) != 1 {
		t.Fatalf("approved repository did not enqueue: %d", code)
	}
}
