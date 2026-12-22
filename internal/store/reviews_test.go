package store

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"path/filepath"
	"testing"
)

func TestReviewEvidence(t *testing.T) {
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	path := filepath.Join(t.TempDir(), "reviews.db")
	db, err := Open(path, key)
	must(err)
	for _, r := range []ReviewRecord{
		{ID: "b", Scope: "app", Head: "h", Created: 2, Status: ReviewFailed},
		{ID: "a", Scope: "app", Head: "h", Created: 2, Status: ReviewSucceeded},
		{ID: "z", Scope: "app", Head: "h", Created: 1, Status: ReviewSucceeded},
		{ID: "c", Scope: "app", Head: "other", Created: 3},
		{ID: "d", Scope: "other", Head: "h", Created: 4},
	} {
		r.Delivery = r.ID
		if r.Scope == "app" && r.Head == "h" {
			r.Evidence = "hash"
		}
		must(db.InsertReview(ctx, r, nil))
	}
	rows, err := db.HeadReviews(ctx, "app", "h", 2)
	must(err)
	if len(rows) != 2 || rows[0].ID != "b" || rows[1].ID != "a" {
		t.Fatal(rows)
	}
	r, err := db.LatestEvidence(ctx, "hash")
	must(err)
	if r.ID != "b" || r.Status != ReviewFailed {
		t.Fatal(r)
	}
	r.Evidence, r.Payload, r.Created = "changed", []byte("snapshot"), 0
	must(db.UpdateReview(ctx, r))
	r.Evidence = "stale"
	if err := db.UpdateReview(ctx, r); !errors.Is(err, ErrReviewConflict) {
		t.Fatal(err)
	}
	must(db.Close())
	src, err := OpenSnapshot(path, key)
	must(err)
	defer src.Close()
	dst, err := Open(filepath.Join(t.TempDir(), "copy.db"), key)
	must(err)
	defer dst.Close()
	owner, err := dst.Customer("customer")
	must(err)
	must(owner.CopyReviews(ctx, src, RekeyStandalone))
	for _, s := range []*Store{src, owner} {
		for _, miss := range []string{"", "stale"} {
			if _, err := s.LatestEvidence(ctx, miss); !errors.Is(err, sql.ErrNoRows) {
				t.Fatal(miss, err)
			}
		}
		r, err := s.LatestEvidence(ctx, "changed")
		must(err)
		if r.ID != "b" || r.Created != 2 || r.Revision != 2 || string(r.Payload) != "snapshot" {
			t.Fatal(r)
		}
		r, err = s.LatestEvidence(ctx, "hash")
		must(err)
		if r.ID != "a" {
			t.Fatal(r)
		}
	}
	if _, err := dst.LatestEvidence(ctx, "hash"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	must(owner.DeleteCustomer(ctx))
	must(owner.InsertReview(ctx, ReviewRecord{ID: "a"}, nil))
	if _, err := owner.LatestEvidence(ctx, "hash"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
}

func TestEvidenceWriteFailureAndUpgrade(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "reviews.db")
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	db, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	r := ReviewRecord{ID: "old", Delivery: "old", Payload: []byte("original")}
	if err := db.InsertReview(ctx, r, nil); err != nil {
		t.Fatal(err)
	}
	// Simulate an index write failure and leave a pre-index database on disk.
	if _, err := db.db.Exec(`DROP TRIGGER delete_review_evidence; DROP TABLE review_evidence`); err != nil {
		t.Fatal(err)
	}
	r.Revision, r.Evidence, r.Payload = 1, "hash", []byte("replacement")
	if err := db.UpdateReview(ctx, r); err == nil {
		t.Fatal("update ignored index failure")
	}
	if err := db.InsertReview(ctx, ReviewRecord{ID: "new", Delivery: "new", Evidence: "hash"}, nil); err == nil {
		t.Fatal("insert ignored index failure")
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Reviews(ctx, "", 0, 10)
	if err != nil || len(rows) != 1 || rows[0].Revision != 1 || string(rows[0].Payload) != "original" {
		t.Fatal(rows, err)
	}
	if err := db.UpdateReview(ctx, r); err != nil {
		t.Fatal(err)
	}
	got, err := db.LatestEvidence(ctx, "hash")
	if err != nil || string(got.Payload) != "replacement" {
		t.Fatal(got, err)
	}
}
