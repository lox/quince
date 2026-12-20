package store

import (
	"encoding/base64"
	"path/filepath"
	"testing"
)

func TestCustomerIsolation(t *testing.T) {
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db, err := Open(filepath.Join(t.TempDir(), "shared.db"), base64.StdEncoding.EncodeToString(make([]byte, 32)))
	must(err)
	defer db.Close()
	alice, err := db.Customer("github:13")
	must(err)
	bob, err := db.Customer("github:14")
	must(err)
	for _, s := range []*Store{alice, bob} {
		must(s.InsertReview(ctx, ReviewRecord{ID: "same", Scope: "app", Delivery: "same", Status: ReviewRunning, Payload: []byte(s.customer)}, false))
	}
	if _, err := db.ReviewOwner(ctx, "same"); err == nil {
		t.Fatal("ambiguous source route")
	}
	must(alice.SaveReviewConfiguration(ctx, []byte("alice"), nil, []int64{1}))
	must(bob.SaveReviewConfiguration(ctx, []byte("bob"), nil, []int64{2}))
	if err := bob.SaveReviewConfiguration(ctx, []byte("replaced"), nil, []int64{3, 1}); err == nil {
		t.Fatal("stole installation")
	}
	for id, want := range map[int64]string{1: "github:13", 2: "github:14"} {
		owner, err := db.InstallationOwner(id)
		must(err)
		if owner != want {
			t.Fatal(owner)
		}
	}
	if _, err := db.InstallationOwner(3); err == nil {
		t.Fatal("partial claim")
	}
	must(alice.RecoverReviews(ctx))
	counts, err := alice.ReviewCounts(ctx)
	must(err)
	if counts[ReviewUnknown] != 1 || counts[ReviewRunning] != 0 {
		t.Fatal(counts)
	}
	job, err := alice.Review(ctx, "same")
	must(err)
	job.Status = ReviewCancelled
	must(alice.UpdateReview(ctx, job))
	must(alice.DeleteCustomer(ctx))
	job, err = bob.Review(ctx, "same")
	must(err)
	if job.Status != ReviewRunning || job.Revision != 1 || string(job.Payload) != "github:14" {
		t.Fatal(job)
	}
	cfg, err := bob.LoadToken(ctx, KeyReviewsConfig)
	must(err)
	if string(cfg) != "bob" {
		t.Fatal("claim failure or deletion overwrote Bob's settings")
	}
	owner, err := db.ReviewOwner(ctx, "same")
	must(err)
	if owner != "github:14" {
		t.Fatal(owner)
	}
}
