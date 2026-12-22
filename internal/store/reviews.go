package store

import (
	"context"
	"database/sql"
	"errors"
)

// ReviewRecord indexes an encrypted review snapshot in one customer partition.
// Scope is the immutable App configuration ID; Revision fences stale workers.
type ReviewRecord struct {
	ID, Scope, Delivery, Head, Pull, Status string
	Revision, Created                       int64
	Payload                                 []byte
	Cleanup                                 bool
	MaintenanceAt                           int64
	Evidence                                string // Optional scoped hash; empty writes leave the index unchanged.
}

// ReviewCapacity bounds queued and running reviews per account.
const ReviewCapacity = 100

// Review statuses. Queued and running reviews are active; an unknown outcome
// pauses its account until recovery or the owner resolves it.
const (
	ReviewQueued     = "queued"
	ReviewRunning    = "running"
	ReviewUnapproved = "unapproved"
	ReviewSucceeded  = "succeeded"
	ReviewFailed     = "failed"
	ReviewCancelled  = "cancelled"
	ReviewUnknown    = "unknown"
)

// ReviewStatuses lists every review status, active first.
var ReviewStatuses = []string{ReviewQueued, ReviewRunning, ReviewUnapproved, ReviewSucceeded, ReviewFailed, ReviewCancelled, ReviewUnknown}

// ErrReviewConflict means a delivery/head already exists or a worker lost its claim.
var ErrReviewConflict = errors.New("review already exists or changed")

// InsertReview checks deliveries and queue capacity atomically with the caller's
// comparison of encrypted snapshots for the same head, newest first.
func (s *Store) InsertReview(ctx context.Context, r ReviewRecord, check func(ReviewRecord) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var count int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM reviews WHERE customer_id=? AND scope=? AND delivery=?`, s.customer, r.Scope, r.Delivery).Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return ErrReviewConflict
	}
	if check != nil {
		rows, err := tx.QueryContext(ctx, `SELECT `+reviewColumns+` FROM reviews WHERE customer_id=? AND scope=? AND head=? ORDER BY created DESC,id DESC`, s.customer, r.Scope, r.Head)
		if err != nil {
			return err
		}
		if err := s.visitReviewRows(rows, check); err != nil {
			return err
		}
	}
	if r.Status == ReviewQueued || r.Status == ReviewRunning {
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM reviews WHERE customer_id=? AND status IN ('queued','running')`, s.customer).Scan(&count); err != nil {
			return err
		}
		if count >= ReviewCapacity {
			return errors.New("review queue capacity reached")
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO reviews VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`, s.customer, r.ID, r.Scope, r.Delivery, r.Head, r.Pull, r.Status, 1, r.Created, s.seal("review:"+r.ID, r.Payload), r.Cleanup, r.MaintenanceAt)
	if err != nil {
		return err
	}
	if err := s.indexEvidence(ctx, tx, r); err != nil {
		return err
	}
	return tx.Commit()
}

const reviewColumns = `id,scope,delivery,head,pull,status,revision,created,payload`

func (s *Store) indexEvidence(ctx context.Context, tx *sql.Tx, r ReviewRecord) error {
	if r.Evidence == "" {
		return nil
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO review_evidence(customer_id,id,evidence,review_created)
 SELECT customer_id,id,?,created FROM reviews WHERE customer_id=? AND id=?
 ON CONFLICT(customer_id,id) DO UPDATE SET evidence=excluded.evidence`, r.Evidence, s.customer, r.ID)
	return err
}

// LatestEvidence returns the newest snapshot of any status for this scoped hash,
// or sql.ErrNoRows if no review has been indexed under it.
func (s *Store) LatestEvidence(ctx context.Context, key string) (ReviewRecord, error) {
	if !s.hasEvidence || key == "" {
		return ReviewRecord{}, sql.ErrNoRows
	}
	r, err := s.scanReview(s.db.QueryRowContext(ctx, `SELECT `+reviewColumns+`
 FROM review_evidence JOIN reviews USING(customer_id,id)
 WHERE customer_id=? AND evidence=? ORDER BY review_created DESC,id DESC LIMIT 1`, s.customer, key))
	if err == nil {
		r.Evidence = key
	}
	return r, err
}

// Reviews returns a bounded page, newest first. An empty status lists all states.
func (s *Store) Reviews(ctx context.Context, status string, before int64, limit int) ([]ReviewRecord, error) {
	return s.queryReviews(ctx, limit, `(?='' OR status=?) AND (?=0 OR created<?) ORDER BY created DESC,id DESC LIMIT ?`, status, status, before, before, limit)
}

// QueuedReviews returns queued reviews oldest first, the order they run in.
func (s *Store) QueuedReviews(ctx context.Context, limit int) ([]ReviewRecord, error) {
	return s.queryReviews(ctx, limit, `status='queued' ORDER BY created,id LIMIT ?`, limit)
}

// ReviewsSince returns one status's reviews created at or after since,
// newest first, reading only that status.
func (s *Store) ReviewsSince(ctx context.Context, status string, since int64, limit int) ([]ReviewRecord, error) {
	return s.queryReviews(ctx, limit, `status=? AND created>=? ORDER BY created DESC,id DESC LIMIT ?`, status, since, limit)
}

// MaintenanceReviews returns reviews with cleanup pending or an unknown
// outcome, least recently maintained first.
func (s *Store) MaintenanceReviews(ctx context.Context, limit int) ([]ReviewRecord, error) {
	return s.queryReviews(ctx, limit, `(cleanup=1 OR status='unknown') ORDER BY maintenance_at,created,id LIMIT ?`, limit)
}

// PullReviews returns one App's snapshots newest first. Empty status includes all states.
func (s *Store) PullReviews(ctx context.Context, scope, pull, status string, limit int) ([]ReviewRecord, error) {
	if status == "" {
		return s.queryReviews(ctx, limit, `scope=? AND pull=? ORDER BY created DESC,id DESC LIMIT ?`, scope, pull, limit)
	}
	return s.queryReviews(ctx, limit, `scope=? AND pull=? AND status=? ORDER BY created DESC,id DESC LIMIT ?`, scope, pull, status, limit)
}

// HeadReviews returns one App's snapshots for an exact head, newest first.
func (s *Store) HeadReviews(ctx context.Context, scope, head string, limit int) ([]ReviewRecord, error) {
	return s.queryReviews(ctx, limit, `scope=? AND head=? ORDER BY created DESC,id DESC LIMIT ?`, scope, head, limit)
}

func (s *Store) queryReviews(ctx context.Context, limit int, query string, args ...any) ([]ReviewRecord, error) {
	if limit < 1 || limit > 1000 {
		return nil, errors.New("invalid review page size")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+reviewColumns+` FROM reviews WHERE customer_id=? AND `+query, append([]any{s.customer}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []ReviewRecord
	for rows.Next() {
		r, err := s.scanReview(rows)
		if err != nil {
			return nil, err
		}
		records = append(records, r)
	}
	return records, rows.Err()
}

// ReviewCounts counts every review by status in one read.
func (s *Store) ReviewCounts(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT status,count(*) FROM reviews WHERE customer_id=? GROUP BY status`, s.customer)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := map[string]int{}
	for rows.Next() {
		var status string
		var n int
		if err := rows.Scan(&status, &n); err != nil {
			return nil, err
		}
		counts[status] = n
	}
	return counts, rows.Err()
}

// Review retrieves one snapshot, including its revision fence.
func (s *Store) Review(ctx context.Context, id string) (ReviewRecord, error) {
	return s.scanReview(s.db.QueryRowContext(ctx, `SELECT `+reviewColumns+` FROM reviews WHERE `+s.partition()+`=? AND id=?`, s.customer, id))
}

// VisitReviews reads a creation-time window from one snapshot without retaining
// all decrypted payloads in memory. The visitor must not write to the store.
func (s *Store) VisitReviews(ctx context.Context, since, until int64, visit func(ReviewRecord) error) error {
	return s.visitReviews(ctx, visit, `created>=? AND created<?`, since, until)
}

// VisitOutstandingReviews includes every job that might still need its original key.
func (s *Store) VisitOutstandingReviews(ctx context.Context, visit func(ReviewRecord) error) error {
	return s.visitReviews(ctx, visit, `cleanup=1 OR status IN ('queued','running','unknown')`)
}

// VisitUnapprovedReviews reads all waiting requests, including older history pages.
func (s *Store) VisitUnapprovedReviews(ctx context.Context, visit func(ReviewRecord) error) error {
	return s.visitReviews(ctx, visit, `status='unapproved'`)
}

func (s *Store) visitReviews(ctx context.Context, visit func(ReviewRecord) error, where string, args ...any) error {
	rows, err := s.db.QueryContext(ctx, `SELECT `+reviewColumns+` FROM reviews WHERE `+s.partition()+`=? AND (`+where+`)`, append([]any{s.customer}, args...)...)
	if err != nil {
		return err
	}
	return s.visitReviewRows(rows, visit)
}

func (s *Store) visitReviewRows(rows *sql.Rows, visit func(ReviewRecord) error) error {
	defer rows.Close()
	for rows.Next() {
		r, err := s.scanReview(rows)
		if err != nil {
			return err
		}
		if err := visit(r); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (s *Store) scanReview(row interface{ Scan(...any) error }) (ReviewRecord, error) {
	var r ReviewRecord
	err := row.Scan(&r.ID, &r.Scope, &r.Delivery, &r.Head, &r.Pull, &r.Status, &r.Revision, &r.Created, &r.Payload)
	if err == nil {
		r.Payload, err = s.open("review:"+r.ID, r.Payload)
	}
	return r, err
}

// UpdateReview claims or transitions a snapshot only if its revision still owns it.
func (s *Store) UpdateReview(ctx context.Context, r ReviewRecord) error {
	if r.Evidence == "" {
		return s.updateReview(ctx, s.db.ExecContext, r)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.updateReview(ctx, tx.ExecContext, r); err != nil {
		return err
	}
	if err := s.indexEvidence(ctx, tx, r); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) updateReview(ctx context.Context, exec func(context.Context, string, ...any) (sql.Result, error), r ReviewRecord) error {
	result, err := exec(ctx, `UPDATE reviews SET status=?,revision=revision+1,payload=?,cleanup=?,maintenance_at=? WHERE customer_id=? AND id=? AND scope=? AND revision=?`, r.Status, s.seal("review:"+r.ID, r.Payload), r.Cleanup, r.MaintenanceAt, s.customer, r.ID, r.Scope, r.Revision)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrReviewConflict
	}
	return nil
}

// RecoverReviews never replays an ambiguous external write after a crash.
// The service can recover known checks/threads from their persisted snapshots.
func (s *Store) RecoverReviews(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE reviews SET status='unknown',revision=revision+1 WHERE `+s.partition()+`=? AND status='running'`, s.customer)
	return err
}
