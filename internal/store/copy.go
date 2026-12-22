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
	importCustomer
)

// SharedRegistry replaces the old file list once every linked account is in SQLite.
const SharedRegistry = "shared-v1"

// ImportCustomers commits all legacy owners and the format marker together.
// Unlike an offline transfer, startup must preserve interrupted work for recovery.
func (s *Store) ImportCustomers(ctx context.Context, ids []string, open func(string) (*Store, error)) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, id := range ids {
		dst, err := s.Customer(id)
		if err != nil {
			return err
		}
		src, err := open(id)
		if err != nil {
			return err
		}
		err = src.CheckService()
		if err == nil {
			err = dst.copyPartition(ctx, tx, src, importCustomer)
		}
		if err = errors.Join(err, src.Close()); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM tokens WHERE customer_id='' AND id=?`, KeyAccountProvisioning); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT OR REPLACE INTO tokens VALUES ('',?,?)`, KeyAccountRegistry, s.seal("token:"+KeyAccountRegistry, []byte(SharedRegistry))); err != nil {
		return err
	}
	return tx.Commit()
}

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
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `DELETE FROM reviews WHERE `+s.partition()+`=?`, s.customer); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM tokens WHERE `+s.partition()+`=? AND (id IN (?,?,?) OR id GLOB 'reviews/trunk/*')`, s.customer, KeyReviewsConfig, KeyReviewsPending, KeyReviewSigning); err != nil {
		return err
	}
	if err := s.copyPartition(ctx, tx, src, mode); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) copyPartition(ctx context.Context, tx *sql.Tx, src *Store, mode CopyMode) error {
	if err := copyTokens(ctx, tx, src, s, mode); err != nil {
		return err
	}
	from := `'' FROM reviews`
	if src.hasEvidence && s.hasEvidence {
		from = `coalesce(evidence,'') FROM reviews LEFT JOIN review_evidence USING(customer_id,id)`
	}
	rows, err := src.db.QueryContext(ctx, `SELECT `+reviewColumns+`,cleanup,maintenance_at,`+from+` WHERE `+src.partition()+`=?`, src.customer)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r ReviewRecord
		if err = rows.Scan(&r.ID, &r.Scope, &r.Delivery, &r.Head, &r.Pull, &r.Status, &r.Revision, &r.Created, &r.Payload, &r.Cleanup, &r.MaintenanceAt, &r.Evidence); err != nil {
			return err
		}
		if mode != importCustomer && (r.Status == ReviewRunning || r.Status == ReviewUnknown) {
			return errors.New("resolve running and unknown reviews before copying")
		}
		id := "review:" + r.ID
		raw, err := src.open(id, r.Payload)
		if err != nil {
			return err
		}
		query := `INSERT INTO reviews VALUES (?,?,?,?,?,?,?,?,?,?,?)`
		args := []any{r.ID, r.Scope, r.Delivery, r.Head, r.Pull, r.Status, r.Revision, r.Created, s.seal(id, raw), r.Cleanup, r.MaintenanceAt}
		if !s.legacy {
			query = `INSERT INTO reviews VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`
			args = append([]any{s.customer}, args...)
		}
		if _, err = tx.ExecContext(ctx, query, args...); err != nil {
			return err
		}
		if err := s.indexEvidence(ctx, tx, r); err != nil {
			return err
		}
	}
	return rows.Err()
}

func copyTokens(ctx context.Context, tx *sql.Tx, src, dst *Store, mode CopyMode) error {
	query := `SELECT id,payload FROM tokens WHERE (id IN (?,?,?) OR id GLOB 'reviews/trunk/*')`
	args := []any{KeyReviewsConfig, KeyReviewsPending, KeyReviewSigning}
	if mode == importCustomer {
		query = `SELECT id,payload FROM tokens WHERE 1`
		args = nil
	} else if mode == RekeyStandalone {
		if err := src.CheckService(); err != nil {
			return err
		}
		// The caller binds each owner and publishes the registry only after all accounts verify.
		query = `SELECT id,payload FROM tokens WHERE id NOT IN (?,?,?)`
		args = []any{KeyAccountIdentity, KeyAccountRegistry, KeyAccountProvisioning}
	}
	rows, err := src.db.QueryContext(ctx, query+` AND `+src.partition()+`=?`, append(args, src.customer)...)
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
		if (mode == ExtractReviews || mode == RestoreGateway) && len(raw) == 0 {
			continue
		}
		sealed := dst.seal("token:"+id, raw)
		if dst.legacy {
			_, err = tx.ExecContext(ctx, `INSERT INTO tokens VALUES (?,?)`, id, sealed)
		} else {
			_, err = tx.ExecContext(ctx, `INSERT INTO tokens VALUES (?,?,?)`, dst.customer, id, sealed)
		}
		if err != nil {
			return err
		}
	}
	return rows.Err()
}
