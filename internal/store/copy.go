package store

import (
	"context"
	"database/sql"
	"errors"
)

// CopyMode distinguishes gateway transfers from standalone storage key rotation.
type CopyMode int

const (
	ExtractReviews CopyMode = iota
	RestoreGateway
	RekeyStandalone
)

// CopyReviews copies the review partition of an offline staging copy.
// Only standalone key rotation may carry additional onboarding records.
// Preserve revisions, scheduling and deduplication indexes, including reruns
// with the same head. Normal intake deliberately cannot reconstruct them.
func (s *Store) CopyReviews(ctx context.Context, src *Store, mode CopyMode) error {
	rollback := mode == RestoreGateway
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
	if err := copyTokens(ctx, tx, src, s, mode); err != nil {
		return err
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

func copyTokens(ctx context.Context, tx *sql.Tx, src, dst *Store, mode CopyMode) error {
	query := `SELECT id,payload FROM tokens WHERE id IN (?,?)`
	args := []any{KeyReviewsConfig, KeyReviewsPending}
	if mode == RekeyStandalone {
		if err := src.CheckService(); err != nil {
			return err
		}
		// The caller binds each owner and publishes the registry only after all accounts verify.
		query = `SELECT id,payload FROM tokens WHERE id NOT IN (?,?,?)`
		args = []any{KeyAccountIdentity, KeyAccountRegistry, KeyAccountProvisioning}
	}
	rows, err := src.db.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var payload []byte
		if err := rows.Scan(&id, &payload); err != nil {
			return err
		}
		raw, err := src.open("token:"+id, payload)
		if err != nil {
			return err
		}
		if mode != RekeyStandalone && len(raw) == 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO tokens VALUES (?,?)", id, dst.seal("token:"+id, raw)); err != nil {
			return err
		}
	}
	return rows.Err()
}
