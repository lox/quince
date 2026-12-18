package store

import (
	"context"
	"errors"
)

// CopyReviews replaces only the review partition of an offline staging copy.
// Preserve revisions, scheduling and deduplication indexes, including reruns
// with the same head. Normal intake deliberately cannot reconstruct them.
func (s *Store) CopyReviews(ctx context.Context, src *Store, rollback bool) error {
	var version int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if rollback && version != 1 || !rollback && version != 0 {
		return errors.New("unexpected destination schema")
	}
	if err := s.InitReviews(ctx); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `DELETE FROM reviews; DELETE FROM tokens WHERE id IN (?,?)`, KeyReviewsConfig, KeyReviewsPending); err != nil {
		return err
	}
	for _, id := range []string{KeyReviewsConfig, KeyReviewsPending} {
		raw, err := src.LoadToken(ctx, id)
		if err != nil {
			return err
		}
		if len(raw) > 0 {
			if _, err = tx.ExecContext(ctx, "INSERT INTO tokens VALUES (?,?)", id, s.seal("token:"+id, raw)); err != nil {
				return err
			}
		}
	}
	rows, err := src.db.QueryContext(ctx, `SELECT `+reviewColumns+`,cleanup,maintenance_at FROM reviews`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r ReviewRecord
		if err = rows.Scan(&r.ID, &r.Scope, &r.Delivery, &r.Head, &r.Pull, &r.Status, &r.Revision, &r.Created, &r.Payload, &r.Cleanup, &r.MaintenanceAt); err != nil {
			return err
		}
		if r.Status == ReviewRunning || r.Status == ReviewUnknown {
			return errors.New("resolve running and unknown reviews before copying")
		}
		id := "review:" + r.ID
		raw, err := src.open(id, r.Payload)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO reviews VALUES (?,?,?,?,?,?,?,?,?,?,?)`, r.ID, r.Scope, r.Delivery, r.Head, r.Pull, r.Status, r.Revision, r.Created, s.seal(id, raw), r.Cleanup, r.MaintenanceAt); err != nil {
			return err
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	return tx.Commit()
}
