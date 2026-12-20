// Package store persists encrypted credentials and the single-owner operation ledger.
package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite"
)

// Store is a single-process SQLite ledger. Payloads and credentials are encrypted.
type Store struct {
	db   *sql.DB
	aead cipher.AEAD
	lock *os.File
}

func lockDatabase(path string) (*os.File, error) {
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("database already in use by another gateway")
	}
	return lock, nil
}

// Open takes the same process lock as the gateway, including for offline copies.
func Open(path, key string) (*Store, error) {
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	lock, err := lockDatabase(path)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		lock.Close()
		return nil, err
	}
	f.Close()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		lock.Close()
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db, aead: aead, lock: lock}
	if _, err = db.Exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS tokens (id TEXT PRIMARY KEY, payload BLOB NOT NULL);`); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// CheckService rejects an accidental mount of the full gateway database.
func (s *Store) CheckService() error {
	var version int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version != 0 {
		return errors.New("use an extracted review database")
	}
	return nil
}

func newAEAD(key string) (cipher.AEAD, error) {
	b, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(b) != 32 {
		return nil, errors.New("encryption key must be base64-encoded 32 bytes")
	}
	block, err := aes.NewCipher(b)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// Close releases the database and process lock.
func (s *Store) Close() error { return errors.Join(s.db.Close(), s.lock.Close()) }

func (s *Store) seal(id string, b []byte) []byte {
	return s.aead.Seal(nil, nil, b, []byte(id))
}
func (s *Store) open(id string, b []byte) ([]byte, error) {
	return s.aead.Open(nil, nil, b, []byte(id))
}

// LoadToken returns the record stored under id, or nil. See keys.go.
func (s *Store) LoadToken(ctx context.Context, id string) ([]byte, error) {
	var b []byte
	err := s.db.QueryRowContext(ctx, "SELECT payload FROM tokens WHERE id=?", id).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s.open("token:"+id, b)
}

// Reserve inserts an immutable record only if its key is unclaimed.
func (s *Store) Reserve(ctx context.Context, b []byte, id string) (bool, error) {
	return s.ReserveAll(ctx, map[string][]byte{id: b})
}

// ReserveAll inserts the entire set or nothing if any key is already taken.
func (s *Store) ReserveAll(ctx context.Context, records map[string][]byte) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	for id, b := range records {
		result, err := tx.ExecContext(ctx, "INSERT INTO tokens VALUES (?,?) ON CONFLICT(id) DO NOTHING", id, s.seal("token:"+id, b))
		if err != nil {
			return false, err
		}
		if n, err := result.RowsAffected(); err != nil || n == 0 {
			return false, err
		}
	}
	return true, tx.Commit()
}

// SaveToken stores b under id. See keys.go.
// An explicit transaction ensures cancellation either rolls back before commit
// or lets Commit finish without reporting a committed write as cancelled.
func (s *Store) SaveToken(ctx context.Context, id string, b []byte) error {
	return s.saveToken(ctx, id, b, nil)
}

// SaveReviewConfiguration commits the policy and retires obsolete approval
// requests together, so a failed save leaves the original requests usable.
func (s *Store) SaveReviewConfiguration(ctx context.Context, b []byte, cancelled []ReviewRecord) error {
	return s.saveToken(ctx, KeyReviewsConfig, b, cancelled)
}

// DeleteCustomer retains only the ledger identity and an encrypted tombstone
// so a stale invitation cannot recreate the account after restart.
func (s *Store) DeleteCustomer(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `DELETE FROM reviews`); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM tokens WHERE id != ?`, KeyAccountIdentity); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO tokens VALUES (?,?)`, KeyCustomerDeleted, s.seal("token:"+KeyCustomerDeleted, []byte("deleted"))); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) saveToken(ctx context.Context, id string, b []byte, cancelled []ReviewRecord) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "INSERT INTO tokens VALUES (?,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload", id, s.seal("token:"+id, b)); err != nil {
		return err
	}
	for _, r := range cancelled {
		if err := s.updateReview(ctx, tx.ExecContext, r); err != nil {
			return err
		}
	}
	return tx.Commit()
}
