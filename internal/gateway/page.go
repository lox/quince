package gateway

import (
	"embed"
	"html/template"
	"log/slog"
	"net/http"
	"time"

	"ampcode.com/lox/quince/internal/browserauth"
	"ampcode.com/lox/quince/internal/reviews"
	"ampcode.com/lox/quince/internal/webui"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type Config struct {
	BaseURL, Database, AmpUserID string
	Demo                         bool
}

type Gateway struct {
	cfg     Config
	Reviews *reviews.Service
}

//go:embed assets/workspace.js
var assets embed.FS

var workspaceJS = webui.VersionedURL(assets, "/assets/workspace.js")

var page = template.Must(template.New("page").Funcs(reviewTemplateFuncs).Funcs(template.FuncMap{
	"iso":           func(epoch int64) string { return time.Unix(epoch, 0).UTC().Format(time.RFC3339) },
	"elapsed":       func(start time.Time) time.Duration { return time.Since(start).Round(time.Microsecond) },
	"workspaceJS":   func() string { return workspaceJS },
	"githubAppSlug": webui.GitHubAppSlug,
}).Parse(`<!doctype html>
<html lang="en" class="dashboard"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{if eq .Tab "deploys"}}Deploys{{else}}Reviews{{end}} · Quince</title>` + webui.Head + `</head>
<body><a class="skip" href="#main">Skip to content</a><header class="topbar"><a class="brand" href="/"><img src="` + webui.Logo + `" alt="Quince" width="970" height="280"></a>{{if not .ReviewDemo}}{{template "tabs" .}}{{end}}{{template "user-menu" .}}</header>
<main id="main">{{if .Workspace}}{{template "workspace" .Workspace}}{{else if .Claim}}{{template "attestation" .}}{{else}}{{template "reviews" .}}{{end}}
<footer class="render-time">Rendered in {{elapsed .Start}}</footer></main></body></html>` + webui.UserMenu + reviewsHTML + workspaceHTML))

func (g *Gateway) render(w http.ResponseWriter, r *http.Request, data map[string]any) {
	data["User"] = browserauth.User(r.Context())
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := page.Execute(w, data); err != nil {
		slog.Error("render reviews", "error", err)
	}
}

func parseForm(w http.ResponseWriter, r *http.Request, limit int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	return r.ParseForm()
}

func (g *Gateway) UI() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /assets/workspace.js", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() == workspaceJS {
			w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
		}
		http.ServeFileFS(w, r, assets, "assets/workspace.js")
	})
	mux.HandleFunc("GET /deploys", g.workspacePage)
	for _, path := range []string{"/repositories", "/connections", "/settings"} {
		mux.HandleFunc("GET "+path, g.workspacePage)
		mux.HandleFunc("POST "+path, g.workspacePage)
	}
	g.registerReviews(mux)
	return http.NewCrossOriginProtection().Handler(mux)
}

func (g *Gateway) mcpHandler() http.Handler {
	s := mcp.NewServer(&mcp.Implementation{Name: "quince", Version: "1"}, nil)
	g.registerReviewTools(s)
	return serveMCP(s)
}

func serveMCP(s *mcp.Server) http.Handler {
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, MaxRequestBodyBytes: 1 << 20})
}

func New(cfg Config, service *reviews.Service, v *AmpVerifier) (*Gateway, http.Handler) {
	g := &Gateway{cfg: cfg, Reviews: service}
	mux := http.NewServeMux()
	mux.Handle("/mcp", g.ampAuthenticated(v.verifier, g.mcpHandler()))
	mux.Handle("/", g.UI())
	return g, mux
}
