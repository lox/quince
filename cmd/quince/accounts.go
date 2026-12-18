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

// accountRegistry owns isolated runtimes keyed only by verified Amp user ID.
type accountRegistry struct {
	provisionMu sync.Mutex
	mu          sync.RWMutex
	ctx         context.Context
	primary     *accountRuntime
	config      accountConfig
	users       map[string]*accountRuntime
	open        func(accountConfig) (*accountRuntime, error)
	start       func(*accountRuntime)
}

func newRegistry(ctx context.Context, primary *accountRuntime, config accountConfig, open func(accountConfig) (*accountRuntime, error)) (*accountRegistry, error) {
	r := &accountRegistry{ctx: ctx, primary: primary, config: config, users: map[string]*accountRuntime{config.Config.AmpUserID: primary}, open: open}
	raw, err := primary.store.LoadToken(ctx, store.KeyAccountRegistry)
	if err != nil {
		return nil, err
	}
	ids := []string{config.Config.AmpUserID}
	if len(raw) != 0 && (json.Unmarshal(raw, &ids) != nil || !slices.Contains(ids, config.Config.AmpUserID)) {
		return nil, errors.New("invalid account registry")
	}
	pending, err := primary.store.LoadToken(ctx, store.KeyAccountProvisioning)
	if err != nil {
		return nil, err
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
		return nil, err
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
			r.close()
			return nil, errors.New("invalid or duplicate account ID")
		}
		seen[id] = true
		if id == config.Config.AmpUserID {
			continue
		}
		cfg, err := r.userConfig(id)
		if err != nil {
			r.close()
			return nil, err
		}
		if _, err := os.Stat(cfg.Config.Database); err != nil && !(id == creating && errors.Is(err, os.ErrNotExist)) {
			r.close()
			return nil, fmt.Errorf("restore complete account data before restarting: %w", err)
		}
		delete(unreferenced, filepath.Base(cfg.Config.Database))
		account, err := open(cfg)
		if err != nil {
			r.close()
			return nil, err
		}
		r.users[id] = account
	}
	if len(unreferenced) != 0 {
		r.close()
		return nil, errors.New("account databases missing from registry; restore the complete dataset")
	}
	if err := r.save(ctx, ids); err != nil {
		r.close()
		return nil, err
	}
	return r, nil
}

func (r *accountRegistry) save(ctx context.Context, ids []string) error {
	slices.Sort(ids)
	raw, err := json.Marshal(ids)
	if err == nil {
		err = r.primary.store.SaveToken(ctx, store.KeyAccountRegistry, raw)
	}
	if err == nil {
		err = r.primary.store.SaveToken(ctx, store.KeyAccountProvisioning, nil)
	}
	return err
}

func (r *accountRegistry) provision(ctx context.Context, id string) error {
	r.provisionMu.Lock()
	defer r.provisionMu.Unlock()
	if err := r.ctx.Err(); err != nil {
		return errors.New("gateway is shutting down")
	}
	if id == "" || len(id) > 256 || strings.TrimSpace(id) != id {
		return errors.New("invalid Amp user ID")
	}
	r.mu.RLock()
	exists := r.users[id] != nil
	r.mu.RUnlock()
	if exists {
		return nil
	}
	pending, err := r.primary.store.LoadToken(ctx, store.KeyAccountProvisioning)
	if err != nil {
		return err
	}
	if len(pending) != 0 {
		return errors.New("account provisioning interrupted; restart to recover")
	}
	cfg, err := r.userConfig(id)
	if err != nil {
		return err
	}
	if _, err := os.Stat(cfg.Config.Database); !errors.Is(err, os.ErrNotExist) {
		return errors.New("unregistered account database already exists or is inaccessible")
	}
	if err := r.primary.store.SaveToken(ctx, store.KeyAccountProvisioning, []byte(id)); err != nil {
		return err
	}
	account, err := r.open(cfg)
	if err != nil {
		return err
	}
	r.mu.RLock()
	ids := make([]string, 0, len(r.users)+1)
	for user := range r.users {
		ids = append(ids, user)
	}
	r.mu.RUnlock()
	if err := r.save(ctx, append(ids, id)); err != nil {
		account.store.Close()
		return err
	}
	r.mu.Lock()
	r.users[id] = account
	r.mu.Unlock()
	if r.start != nil {
		r.start(account)
	}
	return nil
}

func (r *accountRegistry) userConfig(id string) (accountConfig, error) {
	c := r.config.Config
	key, err := accountKey(r.config.EncryptionKey, accountKeyVersion, "storage", []byte(id))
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

func (r *accountRegistry) close() {
	r.provisionMu.Lock()
	defer r.provisionMu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, account := range r.users {
		if account != r.primary {
			account.store.Close()
		}
	}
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
