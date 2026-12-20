package store

import (
	"context"
	"database/sql"
	"errors"
)

// ReviewRecord indexes an encrypted review snapshot in this owner's database.
// Scope is the immutable App configuration ID; Revision fences stale workers.
type ReviewRecord struct {
	ID, Scope, Delivery, Head, Pull, Status string
	Revision, Created                       int64
	Payload                                 []byte
	Cleanup                                 bool
	MaintenanceAt                           int64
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

// InitReviews creates the additive review ledger without changing MCP recovery.
func (s *Store) InitReviews(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS reviews (
id TEXT PRIMARY KEY, scope TEXT NOT NULL, delivery TEXT NOT NULL,
head TEXT NOT NULL, pull TEXT NOT NULL, status TEXT NOT NULL,
revision INTEGER NOT NULL, created INTEGER NOT NULL, payload BLOB NOT NULL,
cleanup INTEGER NOT NULL, maintenance_at INTEGER NOT NULL,
UNIQUE(scope,delivery));
CREATE INDEX IF NOT EXISTS reviews_queue ON reviews(status,created,id);
CREATE INDEX IF NOT EXISTS reviews_created ON reviews(created);
CREATE INDEX IF NOT EXISTS reviews_head ON reviews(scope,head);
CREATE INDEX IF NOT EXISTS reviews_pull ON reviews(scope,pull);
CREATE INDEX IF NOT EXISTS reviews_maintenance ON reviews(cleanup,maintenance_at);`)
	return err
}

// InsertReview atomically deduplicates deliveries and heads and bounds each
// account's queue. Missing-webhook reconciliation never repeats a known head.
func (s *Store) InsertReview(ctx context.Context, r ReviewRecord, missing bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var count int
	query := `SELECT count(*) FROM reviews WHERE scope=? AND (delivery=? OR (head=? AND status IN ('queued','running','unknown','unapproved')))`
	if missing {
		query = `SELECT count(*) FROM reviews WHERE scope=? AND (delivery=? OR head=?)`
	}
	if err = tx.QueryRowContext(ctx, query, r.Scope, r.Delivery, r.Head).Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return ErrReviewConflict
	}
	if r.Status == ReviewQueued || r.Status == ReviewRunning {
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM reviews WHERE status IN ('queued','running')`).Scan(&count); err != nil {
			return err
		}
		if count >= ReviewCapacity {
			return errors.New("review queue capacity reached")
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO reviews VALUES (?,?,?,?,?,?,?,?,?,?,?)`, r.ID, r.Scope, r.Delivery, r.Head, r.Pull, r.Status, 1, r.Created, s.seal("review:"+r.ID, r.Payload), r.Cleanup, r.MaintenanceAt)
	if err != nil {
		return err
	}
	return tx.Commit()
}

const reviewColumns = `id,scope,delivery,head,pull,status,revision,created,payload`

// Reviews returns a bounded page, newest first. An empty status lists all states.
func (s *Store) Reviews(ctx context.Context, status string, before int64, limit int) ([]ReviewRecord, error) {
	return s.queryReviews(ctx, limit, `SELECT `+reviewColumns+` FROM reviews WHERE (?='' OR status=?) AND (?=0 OR created<?) ORDER BY created DESC,id DESC LIMIT ?`, status, status, before, before, limit)
}

// QueuedReviews returns queued reviews oldest first, the order they run in.
func (s *Store) QueuedReviews(ctx context.Context, limit int) ([]ReviewRecord, error) {
	return s.queryReviews(ctx, limit, `SELECT `+reviewColumns+` FROM reviews WHERE status='queued' ORDER BY created,id LIMIT ?`, limit)
}

// ReviewsSince returns one status's reviews created at or after since,
// newest first, reading only that status.
func (s *Store) ReviewsSince(ctx context.Context, status string, since int64, limit int) ([]ReviewRecord, error) {
	return s.queryReviews(ctx, limit, `SELECT `+reviewColumns+` FROM reviews WHERE status=? AND created>=? ORDER BY created DESC,id DESC LIMIT ?`, status, since, limit)
}

// MaintenanceReviews returns reviews with cleanup pending or an unknown
// outcome, least recently maintained first.
func (s *Store) MaintenanceReviews(ctx context.Context, limit int) ([]ReviewRecord, error) {
	return s.queryReviews(ctx, limit, `SELECT `+reviewColumns+` FROM reviews WHERE cleanup=1 OR status='unknown' ORDER BY maintenance_at,created,id LIMIT ?`, limit)
}

// PullReviews returns one App's latest snapshots for a pull request in one
// status, newest first.
func (s *Store) PullReviews(ctx context.Context, scope, pull, status string, limit int) ([]ReviewRecord, error) {
	return s.queryReviews(ctx, limit, `SELECT `+reviewColumns+` FROM reviews WHERE scope=? AND pull=? AND status=? ORDER BY created DESC,id DESC LIMIT ?`, scope, pull, status, limit)
}

func (s *Store) queryReviews(ctx context.Context, limit int, query string, args ...any) ([]ReviewRecord, error) {
	if limit < 1 || limit > 1000 {
		return nil, errors.New("invalid review page size")
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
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
	rows, err := s.db.QueryContext(ctx, `SELECT status,count(*) FROM reviews GROUP BY status`)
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
	return s.scanReview(s.db.QueryRowContext(ctx, `SELECT `+reviewColumns+` FROM reviews WHERE id=?`, id))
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
	rows, err := s.db.QueryContext(ctx, `SELECT `+reviewColumns+` FROM reviews WHERE `+where, args...)
	if err != nil {
		return err
	}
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
	return s.updateReview(ctx, s.db.ExecContext, r)
}

func (s *Store) updateReview(ctx context.Context, exec func(context.Context, string, ...any) (sql.Result, error), r ReviewRecord) error {
	result, err := exec(ctx, `UPDATE reviews SET status=?,revision=revision+1,payload=?,cleanup=?,maintenance_at=? WHERE id=? AND scope=? AND revision=?`, r.Status, s.seal("review:"+r.ID, r.Payload), r.Cleanup, r.MaintenanceAt, r.ID, r.Scope, r.Revision)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n != 1 {
		return ErrReviewConflict
	}
	return err
}

// RecoverReviews never replays an ambiguous external write after a crash.
// The service can recover known checks/threads from their persisted snapshots.
func (s *Store) RecoverReviews(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE reviews SET status='unknown',revision=revision+1 WHERE status='running'`)
	return err
}
