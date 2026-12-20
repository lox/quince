package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"ampcode.com/lox/quince/internal/browserauth"
	"ampcode.com/lox/quince/internal/gateway"
	"ampcode.com/lox/quince/internal/onboarding"
	"ampcode.com/lox/quince/internal/reviews"
	"ampcode.com/lox/quince/internal/store"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/semaphore"
)

type accountRuntime struct {
	store   *store.Store
	gateway *gateway.Gateway
	handler http.Handler
}

func main() {
	listen := flag.String("listen", ":8080", "HTTP listen address behind HTTPS proxy")
	database := flag.String("database", "reviews.db", "primary database")
	from := flag.String("copy-from", "", "offline: copy reviews from a stopped primary database and its linked accounts")
	var stage string
	flag.Func("rekey-to", "offline: rotate a stopped Quince ledger into a new directory using a new key on stdin", func(dir string) error {
		if dir == "" {
			return errors.New("require a new staging directory")
		}
		stage = dir
		return nil
	})
	rollback := flag.Bool("restore-gateway-stage", false, "replace reviews in a disposable, offline gateway v1 staging copy")
	flag.Parse()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	c := accountConfig{Config: gateway.Config{Database: *database, AmpUserID: os.Getenv("AMP_OWNER_ID"), BaseURL: os.Getenv("PUBLIC_URL")}, EncryptionKey: os.Getenv("QUINCE_STORAGE_KEY")}
	var err error
	if flag.NArg() != 0 || stage != "" && (*from != "" || *rollback) {
		err = errors.New("unexpected arguments or conflicting offline modes")
	} else if stage != "" {
		err = rekey(ctx, c, stage, os.Stdin)
	} else if *rollback && *from == "" {
		err = errors.New("restore requires -copy-from")
	} else if *from != "" {
		mode := store.ExtractReviews
		if *rollback {
			mode = store.RestoreGateway
		}
		err = transfer(ctx, *from, os.Getenv("SOURCE_STORAGE_KEY"), c, mode)
	} else {
		err = serve(ctx, c, *listen)
	}
	if err != nil {
		slog.Error("reviews stopped", "error", err)
		os.Exit(1)
	}
}

const githubAppID = 4690225

func serve(ctx context.Context, c accountConfig, listen string) error {
	host, err := accountHost(c.Config.BaseURL)
	if err != nil {
		return err
	}
	verifier, err := gateway.NewAmpVerifier(ctx, c.Config.BaseURL)
	if err != nil {
		return err
	}
	group, ctx := errgroup.WithContext(ctx)
	slots := semaphore.NewWeighted(3)
	open := func(c accountConfig) (*accountRuntime, error) {
		s, err := store.Open(c.Config.Database, c.EncryptionKey)
		if err != nil {
			return nil, err
		}
		if err = s.CheckService(); err != nil {
			s.Close()
			return nil, err
		}
		if err = bindAccountIdentity(ctx, s, c.Config); err != nil {
			s.Close()
			return nil, err
		}
		service, err := reviews.New(ctx, c.Config.AmpUserID, s, reviews.CLI{}, &reviews.GitHub{}, slots)
		if err != nil {
			s.Close()
			return nil, err
		}
		g, h := gateway.New(c.Config, service, verifier)
		return &accountRuntime{store: s, gateway: g, handler: h}, nil
	}
	primary, err := open(c)
	if err != nil {
		return err
	}
	defer primary.store.Close()
	registry, err := newRegistry(ctx, primary, c, open)
	if err != nil {
		return err
	}
	defer registry.close()
	for _, account := range registry.accounts() {
		if account != primary && len(account.gateway.Reviews.Configuration().Integrations) != 0 {
			return errors.New("linked account has a GitHub App; resolve its routing before starting the shared App")
		}
	}
	service := primary.gateway.Reviews
	if err := service.ProvisionApp(ctx, githubAppID, os.Getenv("QUINCE_GITHUB_PRIVATE_KEY"), os.Getenv("QUINCE_GITHUB_WEBHOOK_SECRET")); err != nil {
		return err
	}
	for id := range service.Configuration().Integrations {
		slog.Info("GitHub App webhook", "url", c.Config.BaseURL+"/webhooks/reviews/"+service.Route()+"/"+id)
	}
	mux := http.NewServeMux()
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	auth, err := registerBrowser(mux, c.Config, primary.store, primary.gateway.Reviews, client)
	if err != nil {
		return err
	}
	mux.HandleFunc("/mcp", registry.workload)
	verifier.RegisterSource(mux, service)
	mux.HandleFunc("POST /webhooks/reviews/{owner}/{app}", registry.reviewWebhook)
	mux.Handle("GET /health", health(ctx, registry.accounts, "/proc/meminfo"))
	auth.RegisterSite(mux, http.HandlerFunc(registry.browser))
	server := http.Server{Handler: securityHeaders(accountRouter(ctx, host, mux)), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 90 * time.Second}
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	for _, a := range registry.accounts() {
		group.Go(func() error { return a.gateway.Reviews.Run(ctx) })
	}
	group.Go(func() error {
		err := server.Serve(listener)
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	})
	group.Go(func() error {
		<-ctx.Done()
		// /healthz now returns 503. Keep accepting requests while the edge
		// probes (250 ms interval, 500 ms timeout) withdraw this upstream.
		time.Sleep(time.Second)
		shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	})
	return group.Wait()
}

func registerBrowser(mux *http.ServeMux, cfg gateway.Config, db *store.Store, service *reviews.Service, client *http.Client) (*browserauth.Auth, error) {
	clientID := os.Getenv("QUINCE_GITHUB_CLIENT_ID")
	user, err := strconv.ParseInt(os.Getenv("QUINCE_GITHUB_USER_ID"), 10, 64)
	secret := os.Getenv("QUINCE_GITHUB_CLIENT_SECRET")
	if err != nil || user <= 0 {
		return nil, errors.New("owner setup requires a positive GitHub user ID")
	}
	b := onboarding.Broker{
		Origin: cfg.BaseURL, AppID: githubAppID, Slug: "quince-reviewbot",
		Store: db, Client: client,
	}
	setup := b.OwnerHandler(user, service)
	// A change of provider or either side of the owner mapping ends old sessions.
	identity, _ := json.Marshal([]string{"github-login/v1", cfg.BaseURL, clientID, strconv.FormatInt(user, 10), cfg.AmpUserID})
	key, err := accountKey(os.Getenv("QUINCE_SESSION_KEY"), accountKeyVersion, "browser-session", identity)
	if err != nil {
		return nil, err
	}
	c := browserauth.Config{BaseURL: cfg.BaseURL, AmpUserID: cfg.AmpUserID, ClientID: clientID, ClientSecret: secret, SessionKey: key, Client: client, Setup: setup}
	if os.Getenv("FLY_APP_NAME") != "" {
		c.TrustedClientIPHeader = "Fly-Client-IP"
	}
	auth, err := browserauth.New(c)
	if err != nil {
		return nil, err
	}
	auth.Register(mux)
	mux.Handle("/setup/", auth.Require(setup))
	return auth, nil
}
