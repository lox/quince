package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"ampcode.com/lox/quince/internal/reviews"
	"ampcode.com/lox/quince/internal/store"
	"golang.org/x/sync/semaphore"
)

// Never operate on a running service. Hold both primary locks through the
// entire transfer. A failed staging directory must be discarded as a unit.
func transfer(ctx context.Context, from, key string, to accountConfig, rollback bool) error {
	if key == to.EncryptionKey || to.Config.AmpUserID == "" {
		return errors.New("require different keys and a primary owner")
	}
	src := to
	src.Config.Database = from
	src.EncryptionKey = key
	primary, err := existing(ctx, src)
	if err != nil {
		return err
	}
	defer primary.Close()
	raw, err := primary.LoadToken(ctx, store.KeyAccountRegistry)
	if err != nil {
		return err
	}
	var ids []string
	if json.Unmarshal(raw, &ids) != nil || !slices.Contains(ids, to.Config.AmpUserID) || !slices.IsSorted(ids) || len(slices.Compact(slices.Clone(ids))) != len(ids) {
		return errors.New("invalid source registry")
	}
	entries, err := os.ReadDir(from + ".accounts")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	linked := 0
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".db") {
			linked++
		}
	}
	if linked != len(ids)-1 {
		return errors.New("source account databases do not match registry")
	}
	if !rollback {
		if _, err = os.Stat(to.Config.Database + ".accounts"); !errors.Is(err, os.ErrNotExist) {
			return errors.New("require a clean staging directory")
		}
	}
	dst, err := destination(ctx, to, rollback)
	if err != nil {
		return err
	}
	defer dst.Close()
	if rollback {
		other, err := dst.LoadToken(ctx, store.KeyAccountRegistry)
		if err != nil || string(other) != string(raw) {
			return errors.New("align account registries before rollback")
		}
	}
	// Neither binary accepts an empty registry without its primary owner.
	// Leave the stage unbootable on failure, including a mid-copy crash.
	if err := dst.SaveToken(ctx, store.KeyAccountRegistry, []byte("[]")); err != nil {
		return err
	}
	for _, id := range ids {
		if id == to.Config.AmpUserID {
			continue
		}
		if id == "" || strings.TrimSpace(id) != id {
			return errors.New("invalid linked owner")
		}
		a, err := (&accountRegistry{config: src}).userConfig(id)
		if err != nil {
			return err
		}
		b, err := (&accountRegistry{config: to}).userConfig(id)
		if err != nil {
			return err
		}
		if err = copyLinked(ctx, a, b, rollback); err != nil {
			return err
		}
	}
	if err = copyOwner(ctx, to.Config.AmpUserID, primary, dst, rollback); err != nil {
		return err
	}
	return dst.SaveToken(ctx, store.KeyAccountRegistry, raw)
}

func existing(ctx context.Context, c accountConfig) (*store.Store, error) {
	if _, err := os.Stat(c.Config.Database); err != nil {
		return nil, err
	}
	s, err := store.Open(c.Config.Database, c.EncryptionKey)
	if err != nil {
		return nil, err
	}
	owner, err := s.LoadToken(ctx, store.KeyAccountIdentity)
	pending, e := s.LoadToken(ctx, store.KeyAccountProvisioning)
	if err != nil || e != nil || string(owner) != c.Config.AmpUserID || len(pending) != 0 {
		s.Close()
		return nil, errors.New("database identity mismatch or incomplete provisioning")
	}
	return s, nil
}

func destination(ctx context.Context, c accountConfig, rollback bool) (*store.Store, error) {
	if rollback {
		return existing(ctx, c)
	}
	if _, err := os.Stat(c.Config.Database); !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("destination must be new")
	}
	s, err := store.Open(c.Config.Database, c.EncryptionKey)
	if err != nil {
		return nil, err
	}
	if err = bindAccountIdentity(ctx, s, c.Config); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func copyLinked(ctx context.Context, a, b accountConfig, rollback bool) error {
	src, err := existing(ctx, a)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := destination(ctx, b, rollback)
	if err != nil {
		return err
	}
	defer dst.Close()
	return copyOwner(ctx, b.Config.AmpUserID, src, dst, rollback)
}

func copyOwner(ctx context.Context, owner string, src, dst *store.Store, rollback bool) error {
	if err := dst.CopyReviews(ctx, src, rollback); err != nil {
		return err
	}
	// Read every job back through the runtime's owner and frozen-identity checks.
	service, err := reviews.New(ctx, owner, dst, reviews.CLI{}, &reviews.GitHub{}, semaphore.NewWeighted(1))
	if err != nil {
		return err
	}
	n := 0
	err = src.VisitReviews(ctx, 0, 1<<63-1, func(r store.ReviewRecord) error {
		_, err := service.Review(ctx, r.ID)
		n++
		return err
	})
	if err == nil {
		fmt.Printf("verified %d reviews for one account\n", n)
	}
	return err
}
