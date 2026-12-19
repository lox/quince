// Command quince-onboard runs the staging broker or one isolated tenant.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"ampcode.com/lox/quince/internal/gateway"
	"ampcode.com/lox/quince/internal/onboarding"
	"ampcode.com/lox/quince/internal/store"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8080", "listen address behind a trusted HTTPS proxy")
	database := flag.String("database", "", "dedicated staging database (required)")
	role := flag.String("role", "", "broker or tenant (required)")
	flag.Parse()
	if err := run(*role, *database, *listen); err != nil {
		slog.Error("onboarding stopped", "error", err)
		os.Exit(1)
	}
}

func validOrigin(raw string) bool {
	origin, err := gateway.CanonicalOrigin(raw)
	return err == nil && origin == raw && origin != "https://quince.sh" && !strings.Contains(strings.TrimPrefix(raw, "https://"), ":") && !strings.HasSuffix(raw, ".")
}

func run(role, path, listen string) error {
	origin := os.Getenv("PUBLIC_URL")
	if !validOrigin(origin) || path == "" {
		return errors.New("provide a dedicated staging HTTPS origin and database")
	}
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var handler http.Handler
	var identity string
	db, err := store.Open(path, os.Getenv("ONBOARDING_STORAGE_KEY"))
	if err != nil {
		return err
	}
	defer db.Close()
	switch role {
	case "broker":
		app, err := strconv.ParseInt(os.Getenv("GITHUB_APP_ID"), 10, 64)
		b := onboarding.Broker{Origin: origin, AppID: app, Slug: os.Getenv("GITHUB_APP_SLUG"), ClientID: os.Getenv("GITHUB_CLIENT_ID"), ClientSecret: os.Getenv("GITHUB_CLIENT_SECRET"), Store: db, Client: client}
		if err != nil || app <= 0 || app == 4690225 || b.Slug == "" || b.ClientID == "" || b.ClientSecret == "" || json.Unmarshal([]byte(os.Getenv("ONBOARDING_INVITES")), &b.Invites) != nil || len(b.Invites) == 0 {
			return errors.New("configure the staging GitHub App and invitations")
		}
		seen := map[string]bool{origin: true}
		for user, invite := range b.Invites {
			if user <= 0 || seen[invite.Origin] || !validOrigin(invite.Origin) || len(invite.RuntimeKey) < 32 || seen[invite.RuntimeKey] {
				return errors.New("each GitHub user needs a distinct tenant origin and runtime key")
			}
			seen[invite.Origin], seen[invite.RuntimeKey] = true, true
		}
		identity = fmt.Sprintf("broker:%s:%d", origin, app)
		handler = b.Handler()
	case "tenant":
		user, err := strconv.ParseInt(os.Getenv("GITHUB_USER_ID"), 10, 64)
		a := onboarding.Tenant{Origin: origin, Registry: os.Getenv("ONBOARDING_BROKER"), UserID: user, ActorID: os.Getenv("AMP_SERVICE_ACCOUNT_ID"), RuntimeKey: os.Getenv("ONBOARDING_RUNTIME_KEY"), Store: db, Client: client}
		if err != nil || user <= 0 || !validOrigin(a.Registry) || a.Registry == origin || a.ActorID == "" || len(a.RuntimeKey) < 32 || os.Getenv("GITHUB_CLIENT_SECRET") != "" || os.Getenv("ONBOARDING_INVITES") != "" {
			return errors.New("configure only one invited user, service account and broker for this tenant")
		}
		identity = fmt.Sprintf("tenant:%s:%s:%d:%s", origin, a.Registry, user, a.ActorID)
		handler = a.Handler()
	default:
		return errors.New("choose -role broker or -role tenant")
	}
	ctx := context.Background()
	// Use the review process's identity slot so neither process can adopt the other's volume.
	const key = store.KeyAccountIdentity
	if _, err := db.Reserve(ctx, []byte(identity), key); err != nil {
		return err
	}
	if stored, err := db.LoadToken(ctx, key); err != nil || string(stored) != identity {
		return errors.New("wrong onboarding database identity")
	}
	server := http.Server{Addr: listen, Handler: handler, ReadTimeout: 15 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second}
	return server.ListenAndServe()
}
