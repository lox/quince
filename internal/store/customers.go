package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// Gateway v1 is only opened by the offline transfer tool. Never rewrite its schema.
func (s *Store) partition() string {
	if s.legacy {
		return `''`
	}
	return `customer_id`
}

const evidenceSchema = `CREATE TABLE IF NOT EXISTS review_evidence(
 customer_id TEXT NOT NULL,id TEXT NOT NULL,evidence TEXT NOT NULL,review_created INTEGER NOT NULL,
 PRIMARY KEY(customer_id,id));
 CREATE INDEX IF NOT EXISTS evidence_latest ON review_evidence(customer_id,evidence,review_created,id);
 CREATE TRIGGER IF NOT EXISTS delete_review_evidence AFTER DELETE ON reviews BEGIN
 DELETE FROM review_evidence WHERE customer_id=OLD.customer_id AND id=OLD.id;
 END;`

func (s *Store) initSchema(upgrade bool) error {
	var version, scoped, reviews int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM pragma_table_info('tokens') WHERE name='customer_id'), EXISTS(SELECT 1 FROM sqlite_master WHERE name='reviews')`).Scan(&scoped, &reviews); err != nil {
		return err
	}
	if scoped != 0 {
		if !upgrade {
			return s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='review_evidence')`).Scan(&s.hasEvidence)
		}
		s.hasEvidence = true
		_, err := s.db.Exec(evidenceSchema)
		return err
	}
	if version != 0 || !upgrade {
		s.legacy = true
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if reviews != 0 {
		if _, err = tx.Exec(`ALTER TABLE reviews RENAME TO old_reviews`); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(`ALTER TABLE tokens RENAME TO old_tokens;
 CREATE TABLE tokens(customer_id TEXT NOT NULL,id TEXT NOT NULL,payload BLOB NOT NULL,PRIMARY KEY(customer_id,id));
 INSERT INTO tokens SELECT '',id,payload FROM old_tokens;
 DROP TABLE old_tokens;
 CREATE TABLE installations(id INTEGER PRIMARY KEY,customer_id TEXT NOT NULL);
 CREATE INDEX installation_customer ON installations(customer_id);
 CREATE TABLE reviews(customer_id TEXT NOT NULL,id TEXT NOT NULL,scope TEXT NOT NULL,delivery TEXT NOT NULL,
 head TEXT NOT NULL,pull TEXT NOT NULL,status TEXT NOT NULL,revision INTEGER NOT NULL,created INTEGER NOT NULL,
 payload BLOB NOT NULL,cleanup INTEGER NOT NULL,maintenance_at INTEGER NOT NULL,
 PRIMARY KEY(customer_id,id),UNIQUE(customer_id,scope,delivery));`); err != nil {
		return err
	}
	if reviews != 0 {
		if _, err = tx.Exec(`INSERT INTO reviews SELECT '',` + reviewColumns + `,cleanup,maintenance_at FROM old_reviews; DROP TABLE old_reviews`); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(`CREATE INDEX reviews_job ON reviews(id);
 CREATE INDEX reviews_queue ON reviews(customer_id,status,created,id);
 CREATE INDEX reviews_created ON reviews(customer_id,created,id);
 CREATE INDEX reviews_head ON reviews(customer_id,scope,head);
 CREATE INDEX reviews_pull ON reviews(customer_id,scope,pull);
 CREATE INDEX reviews_maintenance ON reviews(customer_id,cleanup,maintenance_at);` + evidenceSchema); err != nil {
		return err
	}
	s.hasEvidence = true
	return tx.Commit()
}

// Customer returns a view, never another connection or process lock.
func (s *Store) Customer(id string) (*Store, error) {
	if id == "" || strings.ContainsRune(id, 0) || s.legacy || s.customer != "" {
		return nil, errors.New("invalid customer namespace")
	}
	return &Store{db: s.db, aead: s.aead, customer: id, hasEvidence: s.hasEvidence}, nil
}

// Customers lists non-primary owners. The identity record is also the signup record.
func (s *Store) Customers(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT customer_id FROM tokens WHERE customer_id!='' ORDER BY customer_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// IndexInstallations rebuilds routing from existing encrypted settings at startup.
func (s *Store) IndexInstallations(ctx context.Context, ids []int64) error {
	if s.legacy {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.replaceInstallations(ctx, tx, ids); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) replaceInstallations(ctx context.Context, tx *sql.Tx, ids []int64) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM installations WHERE customer_id=?`, s.customer); err != nil {
		return err
	}
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx, `INSERT INTO installations VALUES (?,?)`, id, s.customer); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) InstallationOwner(id int64) (string, error) {
	var owner string
	err := s.db.QueryRow(`SELECT customer_id FROM installations WHERE id=?`, id).Scan(&owner)
	return owner, err
}

func (s *Store) ReviewOwner(ctx context.Context, id string) (string, error) {
	var owner string
	err := s.db.QueryRowContext(ctx, `SELECT min(customer_id) FROM reviews WHERE id=? HAVING count(*)=1`, id).Scan(&owner)
	return owner, err
}
