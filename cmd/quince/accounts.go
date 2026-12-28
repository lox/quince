package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"ampcode.com/lox/quince/internal/gateway"
	"ampcode.com/lox/quince/internal/reviews"
	"ampcode.com/lox/quince/internal/store"
)

type accountConfig struct {
	Config        gateway.Config
	EncryptionKey string
}

func bindAccountIdentity(ctx context.Context, s *store.Store, cfg gateway.Config) error {
	if cfg.AmpUserID == "" {
		return errors.New("AmpUserID is required")
	}
	stored, err := s.LoadToken(ctx, store.KeyAccountIdentity)
	if err != nil {
		return err
	}
	if len(stored) != 0 && !bytes.Equal(stored, []byte(cfg.AmpUserID)) {
		return errors.New("database account identity cannot be reassigned")
	}
	if len(stored) == 0 {
		return s.SaveToken(ctx, store.KeyAccountIdentity, []byte(cfg.AmpUserID))
	}
	return nil
}

// Legacy ledger IDs remain unchanged. New customers use the immutable GitHub ID.
type accountRegistry struct {
	appID   int64
	mu      sync.RWMutex
	open    func(context.Context, string) (*accountRuntime, error)
	start   func(*accountRuntime)
	primary *accountRuntime
	config  accountConfig
	users   map[string]*accountRuntime
}

func newRegistry(ctx context.Context, primary *accountRuntime, config accountConfig, open func(context.Context, string) (*accountRuntime, error)) (*accountRegistry, error) {
	r := &accountRegistry{primary: primary, config: config, open: open, users: map[string]*accountRuntime{config.Config.AmpUserID: primary}}
	raw, err := primary.store.LoadToken(ctx, store.KeyAccountRegistry)
	if err != nil {
		return nil, err
	}
	if string(raw) != store.SharedRegistry {
		if err := r.importLegacy(ctx, raw); err != nil {
			return nil, err
		}
	}
	ids, err := primary.store.Customers(ctx)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		if id == config.Config.AmpUserID {
			return nil, errors.New("duplicate primary account")
		}
		a, err := open(ctx, id)
		if err != nil {
			return nil, err
		}
		r.users[id] = a
	}
	return r, nil
}

func (r *accountRegistry) importLegacy(ctx context.Context, raw []byte) error {
	config, primary := r.config, r.primary
	var linked []string
	ids := []string{config.Config.AmpUserID}
	if len(raw) != 0 && (json.Unmarshal(raw, &ids) != nil || !slices.Contains(ids, config.Config.AmpUserID)) {
		return errors.New("invalid account registry")
	}
	pending, err := primary.store.LoadToken(ctx, store.KeyAccountProvisioning)
	if err != nil {
		return err
	}
	creating := string(pending)
	if creating != "" {
		if slices.Contains(ids, creating) {
			// Publication already completed. A missing database is now an
			// incomplete restore, not unfinished account creation.
			creating = ""
		} else {
			ids = append(ids, creating)
		}
	}
	entries, err := os.ReadDir(config.Config.Database + ".accounts")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	unreferenced := map[string]bool{}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".db") {
			unreferenced[entry.Name()] = true
		}
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if id == "" || strings.TrimSpace(id) != id || seen[id] {
			return errors.New("invalid or duplicate account ID")
		}
		seen[id] = true
		if id == config.Config.AmpUserID {
			continue
		}
		cfg, err := config.legacyAccount(id)
		if err != nil {
			return err
		}
		if _, err := os.Stat(cfg.Config.Database); err != nil && !(id == creating && errors.Is(err, os.ErrNotExist)) {
			return fmt.Errorf("restore complete account data before restarting: %w", err)
		}
		delete(unreferenced, filepath.Base(cfg.Config.Database))
		linked = append(linked, id)
	}
	if len(unreferenced) != 0 {
		return errors.New("account databases missing from registry; restore the complete dataset")
	}
	return primary.store.ImportCustomers(ctx, linked, func(id string) (*store.Store, error) {
		cfg, err := config.legacyAccount(id)
		if err != nil {
			return nil, err
		}
		if id == creating {
			s, err := store.Open(cfg.Config.Database, cfg.EncryptionKey)
			if err != nil {
				return nil, err
			}
			if err := bindAccountIdentity(ctx, s, cfg.Config); err != nil {
				s.Close()
				return nil, err
			}
			return s, nil
		}
		return existing(ctx, cfg)
	})
}

func (config accountConfig) legacyAccount(id string) (accountConfig, error) {
	c := config.Config
	key, err := accountKey(config.EncryptionKey, accountKeyVersion, "storage", []byte(id))
	if err != nil {
		return accountConfig{}, err
	}
	// A linked account shares the deployment's settings and nothing of the
	// primary owner's identity, storage or catalogue.
	cfg := gateway.Config{BaseURL: c.BaseURL, AmpUserID: id, Database: accountDatabase(c.Database, []byte(id))}
	return accountConfig{Config: cfg, EncryptionKey: key}, nil
}

// The primary is closed by main, after serving and workers stop.
func (r *accountRegistry) accounts() []*accountRuntime {
	r.mu.RLock()
	defer r.mu.RUnlock()
	accounts := make([]*accountRuntime, 0, len(r.users))
	for _, account := range r.users {
		accounts = append(accounts, account)
	}
	return accounts
}

func (r *accountRegistry) lookup(id string) *accountRuntime {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.users[id]
}

func (r *accountRegistry) provision(ctx context.Context, id string) (*reviews.Service, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if a := r.users[id]; a != nil {
		return a.gateway.Reviews, nil
	}
	a, err := r.open(ctx, id)
	if err != nil {
		return nil, err
	}
	r.users[id] = a
	r.start(a)
	return a.gateway.Reviews, nil
}

func (r *accountRegistry) installationOwner(id int64) *reviews.Service {
	return r.owner(r.primary.store.InstallationOwner(id))
}

func (r *accountRegistry) owner(id string, err error) *reviews.Service {
	if err != nil {
		return nil
	}
	if id == "" {
		return r.primary.gateway.Reviews
	}
	if a := r.lookup(id); a != nil {
		return a.gateway.Reviews
	}
	return nil
}

// accountKeyVersion labels keys for linked accounts. Version 1 keys belong to
// deployments that only migration still reads.
const accountKeyVersion = "v2"

// accountKey derives a linked account's key for purpose from the deployment's
// master key and the account's identity.
func accountKey(master, version, purpose string, identity []byte) (string, error) {
	key, err := base64.StdEncoding.Strict().DecodeString(master)
	if err != nil || len(key) != 32 {
		return "", errors.New("account master keys must be base64-encoded 32 bytes")
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("amp-mcp-gateway/account/" + version + "/" + purpose + "\x00"))
	mac.Write(identity)
	return base64.StdEncoding.EncodeToString(mac.Sum(nil)), nil
}

// accountDatabase is where the linked account with identity keeps its
// database, beside the primary database.
func accountDatabase(primary string, identity []byte) string {
	hash := sha256.Sum256(identity)
	return filepath.Join(primary+".accounts", hex.EncodeToString(hash[:])+".db")
}
