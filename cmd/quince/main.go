package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"ampcode.com/lox/quince/internal/browserauth"
	"ampcode.com/lox/quince/internal/gateway"
	"ampcode.com/lox/quince/internal/onboarding"
	"ampcode.com/lox/quince/internal/release"
	"ampcode.com/lox/quince/internal/reviews"
	"ampcode.com/lox/quince/internal/store"
	"ampcode.com/lox/quince/internal/webui"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/semaphore"
)

type accountRuntime struct {
	workerFailed atomic.Bool
	mcp          string
	store        *store.Store
	gateway      *gateway.Gateway
	handler      http.Handler
}

// A failed customer ledger needs operator attention, not a restart of every
// other customer's in-flight reviews. Keep readiness separate from /health.
func (a *accountRuntime) run(ctx context.Context) error {
	err := a.gateway.Reviews.Run(ctx)
	if err != nil && a.gateway.Reviews.ScopedOnly() {
		a.workerFailed.Store(true)
		slog.Error("customer worker stopped", "route", a.gateway.Reviews.Route(), "error", err)
		return nil
	}
	return err
}

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "verify" || os.Args[1] == "attest" || os.Args[1] == "gate" || os.Args[1] == "deployed") {
		if err := release.Run(os.Args[1:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "quince:", err)
			os.Exit(1)
		}
		return
	}
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, `Usage: quince [server flags] | COMMAND -h

  verify    Check review coverage or verify a release offline
  attest    Sign a reviewed artifact on a trusted builder
  gate      Check the artifact and live reviews before deployment
  deployed  Read or report the production commit

Server flags:`)
		flag.PrintDefaults()
	}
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
	registry, err := loadAccounts(ctx, c, host, verifier)
	if err != nil {
		return err
	}
	defer registry.primary.store.Close()
	return serveAccounts(ctx, group, c, host, listen, registry, verifier)
}

func loadAccounts(ctx context.Context, c accountConfig, host string, verifier *gateway.AmpVerifier) (*accountRegistry, error) {
	appID := int64(githubAppID)
	if id, slug := os.Getenv("QUINCE_GITHUB_APP_ID"), os.Getenv("QUINCE_GITHUB_APP_SLUG"); id != "" || slug != "" {
		var err error
		appID, err = strconv.ParseInt(id, 10, 64)
		if err != nil || appID <= 0 || !regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`).MatchString(slug) {
			return nil, errors.New("set both QUINCE_GITHUB_APP_ID (positive number) and QUINCE_GITHUB_APP_SLUG (from the App URL)")
		}
	}
	if strings.HasPrefix(c.Config.AmpUserID, "github:") {
		return nil, errors.New("AMP_OWNER_ID must not use the GitHub customer namespace")
	}
	db, err := store.Open(c.Config.Database, c.EncryptionKey)
	if err != nil {
		return nil, err
	}
	if err := db.CheckService(); err != nil {
		db.Close()
		return nil, err
	}
	var primary *accountRuntime
	slots := semaphore.NewWeighted(3)
	open := func(ctx context.Context, id string) (*accountRuntime, error) {
		cfg, s := c.Config, db
		if id != cfg.AmpUserID {
			view, err := db.Customer(id)
			if err != nil {
				return nil, err
			}
			s = view
			cfg.AmpUserID = id
		}
		if err := bindAccountIdentity(ctx, s, cfg); err != nil {
			return nil, err
		}
		service, err := reviews.New(ctx, cfg.AmpUserID, s, reviews.CLI{}, &reviews.GitHub{}, slots)
		if err != nil {
			return nil, err
		}
		service.SetSourceURL("https://" + host + "/review-source")
		if primary == nil {
			err = service.ProvisionApp(ctx, appID, os.Getenv("QUINCE_GITHUB_PRIVATE_KEY"), os.Getenv("QUINCE_GITHUB_WEBHOOK_SECRET"))
		} else if beta := strings.HasPrefix(id, "github:"); beta || len(service.Configuration().Integrations) > 0 {
			err = service.ShareApp(ctx, primary.gateway.Reviews, beta)
			if beta {
				user, err := strconv.ParseInt(strings.TrimPrefix(id, "github:"), 10, 64)
				if err != nil || user <= 0 {
					return nil, errors.New("invalid GitHub customer ID")
				}
				cfg.AmpUserID = ""
			}
		}
		if err != nil {
			return nil, err
		}
		g, h := gateway.New(cfg, service, verifier)
		return &accountRuntime{store: s, gateway: g, handler: h, mcp: cfg.AmpUserID}, nil
	}
	primary, err = open(ctx, c.Config.AmpUserID)
	if err != nil {
		db.Close()
		return nil, err
	}
	registry, err := newRegistry(ctx, primary, c, open)
	if err != nil {
		primary.store.Close()
		return nil, err
	}
	registry.appID = appID
	return registry, nil
}

func serveAccounts(ctx context.Context, group *errgroup.Group, c accountConfig, host, listen string, registry *accountRegistry, verifier *gateway.AmpVerifier) error {
	service := registry.primary.gateway.Reviews
	for id := range service.Configuration().Integrations {
		slog.Info("GitHub App webhook", "url", c.Config.BaseURL+"/webhooks/reviews/"+service.Route()+"/"+id)
	}
	mux := http.NewServeMux()
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	auth, err := registerBrowser(mux, c.Config, registry, client)
	if err != nil {
		return err
	}
	mux.Handle("/mcp", registry.workload(verifier))
	if err := release.Register(mux, service, os.Getenv("QUINCE_RELEASE_REPOSITORY_ID"), os.Getenv("QUINCE_RELEASE_TOKEN_SHA256"), registry.installationOwner); err != nil {
		return err
	}
	verifier.RegisterLocalReviews(mux, registry.installationOwner)
	verifier.RegisterSource(mux, registry.source)
	mux.HandleFunc("POST /webhooks/reviews/{owner}/{app}", registry.reviewWebhook)
	mux.Handle("GET /health", health(ctx, registry.accounts, "/proc/meminfo"))
	auth.RegisterSite(mux, http.HandlerFunc(registry.browser))
	server := http.Server{Handler: securityHeaders(accountRouter(ctx, host, mux)), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 90 * time.Second}
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	registry.start = func(a *accountRuntime) {
		a.gateway.Reviews.StartWhenConnected(func() { group.Go(func() error { return a.run(ctx) }) })
	}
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
		// /healthz now returns 503. Keep accepting requests while the edge
		// probes (250 ms interval, 500 ms timeout) withdraw this upstream.
		time.Sleep(time.Second)
		shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	})
	return group.Wait()
}

func registerBrowser(mux *http.ServeMux, cfg gateway.Config, registry *accountRegistry, client *http.Client) (*browserauth.Auth, error) {
	owner, err := strconv.ParseInt(os.Getenv("QUINCE_GITHUB_USER_ID"), 10, 64)
	if err != nil || owner <= 0 {
		return nil, errors.New("owner setup requires a positive GitHub user ID")
	}
	clientID := os.Getenv("QUINCE_GITHUB_CLIENT_ID")
	secret := os.Getenv("QUINCE_GITHUB_CLIENT_SECRET")
	b := onboarding.Broker{
		Origin: cfg.BaseURL, AppID: registry.appID, Slug: webui.GitHubAppSlug(),
		Client:            client,
		InstallationOwner: registry.installationOwner,
		Customer: func(ctx context.Context, user int64) (string, *reviews.Service, error) {
			id := "github:" + strconv.FormatInt(user, 10)
			if user == owner {
				id = cfg.AmpUserID
			}
			s, err := registry.provision(ctx, id)
			return id, s, err
		},
	}
	setup := b.OwnerHandler()
	// A change of provider or either side of the owner mapping ends old sessions.
	identity, _ := json.Marshal([]string{"github-login/v1", cfg.BaseURL, clientID, os.Getenv("QUINCE_GITHUB_USER_ID"), cfg.AmpUserID})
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
