package main

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"path/filepath"
	"testing"

	"ampcode.com/lox/quince/internal/gateway"
	"ampcode.com/lox/quince/internal/store"
)

// Both accounts have pending repositories. A primary-only copy, or reuse of
// the first account's keys, must not silently replace one owner's settings.
func TestTransferAndRestore(t *testing.T) {
	ctx := t.Context()
	config := func(name string, b byte) accountConfig {
		return accountConfig{Config: gateway.Config{Database: filepath.Join(t.TempDir(), name), AmpUserID: "a"}, EncryptionKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))}
	}
	src, dst := config("gateway.db", 1), config("reviews.db", 2)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	linked := func(c accountConfig) accountConfig {
		l, err := (&accountRegistry{config: c}).userConfig("b")
		must(err)
		return l
	}
	for _, c := range []accountConfig{src, linked(src)} {
		s, err := destination(ctx, c, false)
		must(err)
		must(s.InitReviews(ctx))
		if c.Config.AmpUserID == "a" {
			must(s.SaveToken(ctx, store.KeyAccountRegistry, []byte(`["a","b"]`)))
		}
		must(s.SaveToken(ctx, store.KeyReviewsPending, []byte(`{"Entries":[{"Title":"`+c.Config.AmpUserID+`"}]}`)))
		must(s.SaveToken(ctx, "unrelated", []byte("stay")))
		must(s.Close())
		db, err := sql.Open("sqlite", c.Config.Database)
		must(err)
		_, err = db.Exec("PRAGMA user_version=1")
		must(err)
		must(db.Close())
	}
	must(transfer(ctx, src.Config.Database, src.EncryptionKey, dst, false))
	for _, c := range []accountConfig{dst, linked(dst)} {
		s, err := existing(ctx, c)
		must(err)
		raw, err := s.LoadToken(ctx, store.KeyReviewsPending)
		must(err)
		if string(raw) != `{"Entries":[{"Title":"`+c.Config.AmpUserID+`"}]}` {
			t.Fatal("wrong account")
		}
		v, err := s.LoadToken(ctx, "unrelated")
		must(err)
		if len(v) > 0 {
			t.Fatal("copied unrelated token")
		}
		must(s.SaveToken(ctx, store.KeyReviewsPending, nil))
		must(s.Close())
	}
	must(transfer(ctx, dst.Config.Database, dst.EncryptionKey, src, true))
	for _, c := range []accountConfig{src, linked(src)} {
		s, err := existing(ctx, c)
		must(err)
		raw, err := s.LoadToken(ctx, store.KeyReviewsPending)
		must(err)
		v, err := s.LoadToken(ctx, "unrelated")
		must(err)
		if len(raw) != 0 || string(v) != "stay" {
			t.Fatal("rollback lost changes or damaged unrelated data")
		}
		must(s.Close())
	}
	for _, status := range []string{store.ReviewRunning, store.ReviewUnknown} {
		s, err := existing(ctx, src)
		must(err)
		must(s.InsertReview(ctx, store.ReviewRecord{ID: status, Status: status, Delivery: status, Head: status, Created: 1, Payload: []byte("{}")}, false))
		must(s.Close())
		stage := config("partial.db", 3)
		if err := transfer(ctx, src.Config.Database, src.EncryptionKey, stage, false); err == nil || err.Error() != "resolve running and unknown reviews before copying" {
			t.Fatalf("%s: %v", status, err)
		}
		partial, err := existing(ctx, stage)
		must(err)
		if _, err := newRegistry(ctx, &accountRuntime{store: partial}, stage, nil); err == nil {
			t.Fatal("partial copy booted")
		}
		must(partial.Close())
		s, err = existing(ctx, src)
		must(err)
		r, err := s.Review(ctx, status)
		must(err)
		r.Status = store.ReviewCancelled
		must(s.UpdateReview(ctx, r))
		must(s.Close())
	}
}
