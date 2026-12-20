package main

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"ampcode.com/lox/quince/internal/gateway"
	"ampcode.com/lox/quince/internal/store"
)

func TestStandaloneRekey(t *testing.T) {
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	config := func(b byte) accountConfig {
		return accountConfig{Config: gateway.Config{Database: filepath.Join(t.TempDir(), "reviews.db"), AmpUserID: "primary"}, EncryptionKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))}
	}
	src, dst := config(1), config(2)
	linked := func(c accountConfig) accountConfig {
		l, err := c.legacyAccount("linked")
		must(err)
		return l
	}
	for _, c := range []accountConfig{src, linked(src)} {
		s, err := destination(ctx, c, false)
		must(err)
		if c.Config.AmpUserID == "primary" {
			must(s.SaveToken(ctx, store.KeyAccountRegistry, []byte(`["linked","primary"]`)))
		}
		must(s.SaveToken(ctx, "reserved/42/55", []byte(c.Config.AmpUserID)))
		must(s.SaveToken(ctx, "setup/amp/v1/42/actor", []byte("fixture")))
		must(s.InsertReview(ctx, store.ReviewRecord{
			ID: "job", Scope: "app", Delivery: "delivery", Status: store.ReviewSucceeded, Created: 42,
			Head:    fmt.Sprintf("%x", sha256.Sum256([]byte(`[12,34,"abc"]`))),
			Pull:    fmt.Sprintf("%x", sha256.Sum256([]byte(`[12,34]`))),
			Payload: []byte(fmt.Sprintf(`{"ID":"job","App":"app","OwnerID":%q,"RepositoryID":12,"Number":34,"HeadSHA":"abc","CheckID":56}`, c.Config.AmpUserID)),
		}, false))
		must(s.Close())
	}
	stage := filepath.Join(t.TempDir(), "stage")
	dst.Config.Database = filepath.Join(stage, "reviews.db")
	for _, bad := range []string{src.EncryptionKey, "invalid", dst.EncryptionKey + "\nextra"} {
		if err := rekey(ctx, src, stage, bytes.NewBufferString(bad)); err == nil {
			t.Fatal("accepted invalid rotation key")
		}
	}
	must(rekey(ctx, src, stage, bytes.NewBufferString(dst.EncryptionKey+"\n")))
	if err := rekey(ctx, src, stage, bytes.NewBufferString(dst.EncryptionKey)); err == nil {
		t.Fatal("reused a staging directory")
	}
	for _, c := range []accountConfig{src, linked(src), dst, linked(dst)} {
		s, err := existing(ctx, c)
		must(err)
		if c.Config.AmpUserID == "primary" {
			registry, err := s.LoadToken(ctx, store.KeyAccountRegistry)
			must(err)
			if string(registry) != `["linked","primary"]` {
				t.Fatal("lost account registry")
			}
		}
		claim, err := s.LoadToken(ctx, "reserved/42/55")
		must(err)
		setup, err := s.LoadToken(ctx, "setup/amp/v1/42/actor")
		must(err)
		if string(claim) != c.Config.AmpUserID || string(setup) != "fixture" {
			t.Fatal("lost onboarding records")
		}
		job, err := s.Review(ctx, "job")
		must(err)
		if job.Delivery != "delivery" || job.Revision != 1 || !bytes.Contains(job.Payload, []byte(`"CheckID":56`)) {
			t.Fatal("lost review identity")
		}
		must(s.Close())
	}
	wrong := dst
	wrong.EncryptionKey = src.EncryptionKey
	for _, c := range []accountConfig{wrong, linked(wrong)} {
		if s, err := existing(ctx, c); err == nil {
			s.Close()
			t.Fatal("old key opened rotated account")
		}
	}

	// Recreate the pre-upgrade table layout, including duplicate job and
	// delivery IDs. The ciphertext is still bound to the original owner keys.
	t.Setenv("QUINCE_GITHUB_PRIVATE_KEY", "")
	t.Setenv("QUINCE_GITHUB_WEBHOOK_SECRET", "")
	for _, c := range []accountConfig{src, linked(src)} {
		s, err := existing(ctx, c)
		must(err)
		installation := 101
		if c.Config.AmpUserID == "linked" {
			installation = 102
		}
		settings := fmt.Sprintf(`{"Version":4,"Credentials":{"payer":"sgamp_sa_fixture"},"DefaultCredential":"payer",
		"Integrations":{"app":{"ID":"app","AppID":%d,"PrivateKey":"fixture","WebhookSecret":"fixture","Enabled":true,
		"Installations":[{"ID":%d,"OwnerID":9,"Owner":"org","Repositories":[{"ID":12,"Name":"org/repo","Enabled":true,"Project":"custom/%s","ExecutionCredential":"payer"}]}]}}}`, githubAppID, installation, c.Config.AmpUserID)
		must(s.SaveToken(ctx, store.KeyReviewsConfig, []byte(settings)))
		must(s.Close())
		db, err := sql.Open("sqlite", c.Config.Database)
		must(err)
		_, err = db.Exec(`ALTER TABLE tokens RENAME TO scoped_tokens;
		CREATE TABLE tokens(id TEXT PRIMARY KEY,payload BLOB NOT NULL);
		INSERT INTO tokens SELECT id,payload FROM scoped_tokens;
		DROP TABLE scoped_tokens; DROP TABLE installations;
		ALTER TABLE reviews RENAME TO scoped_reviews;
		CREATE TABLE reviews AS SELECT id,scope,delivery,head,pull,status,revision,created,payload,cleanup,maintenance_at FROM scoped_reviews;
		DROP TABLE scoped_reviews;`)
		must(err)
		must(db.Close())
	}
	for range 2 {
		r, err := loadAccounts(ctx, src, "quince.sh", &gateway.AmpVerifier{})
		must(err)
		for installation, id := range map[int64]string{101: "primary", 102: "linked"} {
			s := r.installationOwner(installation)
			if s == nil || s != r.lookup(id).gateway.Reviews {
				t.Fatal("lost installation", id)
			}
			repo := s.Configuration().Integrations["app"].Installations[0].Repositories[0]
			if repo.Project != "custom/"+id || !repo.Enabled || repo.ExecutionCredential != "payer" || repo.UseDefault {
				t.Fatal("lost pin", repo)
			}
		}
		must(r.primary.store.Close())
		must(os.RemoveAll(src.Config.Database + ".accounts"))
	}
	rotated := config(3)
	stage = filepath.Join(t.TempDir(), "shared")
	rotated.Config.Database = filepath.Join(stage, "reviews.db")
	must(rekey(ctx, src, stage, bytes.NewBufferString(rotated.EncryptionKey)))
	for _, c := range []accountConfig{src, rotated} {
		db, err := existing(ctx, c)
		must(err)
		linked, err := db.Customer("linked")
		must(err)
		for id, view := range map[string]*store.Store{"primary": db, "linked": linked} {
			job, err := view.Review(ctx, "job")
			must(err)
			claim, err := view.LoadToken(ctx, "reserved/42/55")
			must(err)
			if string(claim) != id || job.Revision != 1 || job.Delivery != "delivery" || !bytes.Contains(job.Payload, []byte(`"OwnerID":"`+id+`"`)) {
				t.Fatal("lost customer data", id)
			}
		}
		must(db.Close())
	}
}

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
		l, err := c.legacyAccount("b")
		must(err)
		return l
	}
	for _, c := range []accountConfig{src, linked(src)} {
		s, err := destination(ctx, c, false)
		must(err)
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
	if err := rekey(ctx, src, filepath.Join(t.TempDir(), "stage"), bytes.NewBufferString(dst.EncryptionKey)); err == nil {
		t.Fatal("standalone rotation accepted a gateway database")
	}
	must(transfer(ctx, src.Config.Database, src.EncryptionKey, dst, store.ExtractReviews))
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
	must(transfer(ctx, dst.Config.Database, dst.EncryptionKey, src, store.RestoreGateway))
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
		if err := transfer(ctx, src.Config.Database, src.EncryptionKey, stage, store.ExtractReviews); err == nil || err.Error() != "resolve running and unknown reviews before copying" {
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
