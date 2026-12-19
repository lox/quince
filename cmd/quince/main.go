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
	"golang.org/x/oauth2"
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
	cfg := browserauth.Config{BaseURL: c.Config.BaseURL, AmpUserID: c.Config.AmpUserID, ClientID: os.Getenv("AMP_LOGIN_CLIENT_ID"), ClientSecret: os.Getenv("AMP_OIDC_SECRET"), WorkspaceID: os.Getenv("AMP_WORKSPACE_ID"), APIBaseURL: os.Getenv("AMP_API_BASE_URL")}
	if os.Getenv("FLY_APP_NAME") != "" {
		cfg.TrustedClientIPHeader = "Fly-Client-IP"
	}
	identity, _ := json.Marshal([]string{"amp-login/v2", cfg.ClientID, cfg.WorkspaceID})
	cfg.SessionKey, err = accountKey(os.Getenv("QUINCE_SESSION_KEY"), accountKeyVersion, "browser-session", identity)
	if err != nil {
		return err
	}
	cfg.Login = func(ctx context.Context, id string, _ *oauth2.Token) error { return registry.provision(ctx, id) }
	auth, err := browserauth.New(ctx, cfg)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	auth.Register(mux)
	if err := registerSetup(mux, auth, c.Config, primary.store); err != nil {
		return err
	}
	mux.HandleFunc("/mcp", registry.workload)
	mux.HandleFunc("POST /webhooks/reviews/{owner}/{app}", registry.reviewWebhook)
	mux.Handle("GET /health", health(ctx, registry.accounts, "/proc/meminfo"))
	auth.RegisterSite(mux, http.HandlerFunc(registry.browser))
	server := http.Server{Handler: securityHeaders(accountRouter(host, mux)), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 90 * time.Second}
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	registry.start = func(a *accountRuntime) { group.Go(func() error { return a.gateway.Reviews.Run(ctx) }) }
	for _, a := range registry.accounts() {
		registry.start(a)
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
		shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	})
	return group.Wait()
}

// Only the primary Amp owner can link the existing Reviewbot installations.
func registerSetup(mux *http.ServeMux, auth *browserauth.Auth, cfg gateway.Config, db *store.Store) error {
	clientID := os.Getenv("QUINCE_GITHUB_CLIENT_ID")
	if clientID == "" {
		return nil
	}
	user, err := strconv.ParseInt(os.Getenv("QUINCE_GITHUB_USER_ID"), 10, 64)
	actor := os.Getenv("QUINCE_AMP_SERVICE_ACCOUNT_ID")
	secret := os.Getenv("QUINCE_GITHUB_CLIENT_SECRET")
	if err != nil || user <= 0 || actor == "" || secret == "" || cfg.AmpUserID == "" {
		return errors.New("owner setup requires a GitHub user ID, client secret, Amp owner and service account ID")
	}
	b := onboarding.Broker{
		Origin: cfg.BaseURL, AppID: 4690225, Slug: "quince-reviewbot",
		ClientID: clientID, ClientSecret: secret, Store: db,
		Client: &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
	setup := b.OwnerHandler(user, actor)
	mux.Handle("/setup/", auth.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if browserauth.Subject(r.Context()) != cfg.AmpUserID {
			http.NotFound(w, r)
			return
		}
		setup.ServeHTTP(w, r)
	})))
	return nil
}
