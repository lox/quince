// Package onboarding verifies pending connections without starting reviews.
package onboarding

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"sync"
	"time"

	"ampcode.com/lox/quince/internal/webui"
)

// OAuth verifiers, GitHub sessions and one-time tickets expire on restart.
type cache[T any] struct {
	mu      sync.Mutex
	entries map[string]entry[T]
}
type entry[T any] struct {
	value   T
	expires time.Time
}

func (c *cache[T]) put(value T) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.putLocked(value)
}

func (c *cache[T]) putLocked(value T) string {
	if c.entries == nil {
		c.entries = make(map[string]entry[T])
	}
	now := time.Now()
	for k, v := range c.entries {
		if !v.expires.After(now) {
			delete(c.entries, k)
		}
	}
	if len(c.entries) >= 1024 {
		return ""
	}
	k := rand.Text()
	c.entries[k] = entry[T]{value, now.Add(10 * time.Minute)}
	return k
}

func (c *cache[T]) get(key string, consume bool) (T, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v := c.entries[key]
	if consume {
		delete(c.entries, key)
	}
	return v.value, v.expires.After(time.Now())
}

func cookieValue(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
}

func readJSON(ctx context.Context, client *http.Client, target, token string, value any) int {
	req, err := http.NewRequestWithContext(ctx, "GET", target, nil)
	if err != nil {
		return 0
	}
	req.Header.Set("Authorization", "Bearer "+token)
	return responseJSON(client, req, value)
}

func responseJSON(client *http.Client, req *http.Request, value any) int {
	res, err := client.Do(req)
	if err != nil {
		return 0
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return res.StatusCode
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 2<<20))
	if err != nil || json.Unmarshal(data, value) != nil {
		return 0
	}
	return 200
}

func protect(mux *http.ServeMux, origin string) http.Handler {
	for _, path := range webui.Public {
		mux.HandleFunc("GET "+path, webui.Asset)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "strict-origin")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if "https://"+r.Host != origin {
			http.NotFound(w, r)
			return
		}
		if r.Method == "POST" {
			// /connect explicitly checks the staging broker and tenant origins.
			if r.URL.Path != "/connect" && r.URL.Path != "/redeem" && r.Header.Get("Origin") != origin {
				deny(w)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 8192)
			if r.ParseForm() != nil {
				http.Error(w, "Invalid form", 400)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func deny(w http.ResponseWriter) { render(w, view{Status: 403, Step: "denied"}) }

type view struct {
	Beta                                   bool
	Step, Slug, Ticket, Destination, Actor string
	Error, Credential                      string
	Status                                 int
	Owners                                 []claim
	Unavailable                            bool
	Partial                                bool
	Local                                  bool
}

func (view) Scopes() []string { return requiredScopes }

func render(w http.ResponseWriter, v view) {
	if v.Step == "choose" {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' "+v.Destination)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if v.Status != 0 {
		w.WriteHeader(v.Status)
	}
	_ = page.Execute(w, v)
}

var page = template.Must(template.New("onboarding").Parse(`<!doctype html>
<html lang="en" class="login"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Connect · Quince</title>` + webui.Head + `</head>
<body><div class="login-shell"><header class="login-brand"><img src="/assets/quince-logo-dark.svg" alt="Quince" width="970" height="280"><p>Review pull requests and pushes to main.</p><span class="login-domain">Setup · No new reviews</span></header><main>
{{if or (eq .Step "login") (eq .Step "choose")}}<small>Set up Quince · 1 of 3</small>{{end}}
{{if eq .Step "login"}}<h1>Connect GitHub</h1><p>Sign in with GitHub to set up Quince. Setup won’t start reviews or spend Amp credits.</p><a class="button primary" href="login">Continue with GitHub</a>
{{else if eq .Step "choose"}}<h1>Connect GitHub</h1>
{{if .Owners}}<p>{{if .Local}}Confirm these accounts to continue. You’ll choose which repositories to review later.{{else}}Continue to link these accounts to one Amp service account. This won’t change your review settings.{{end}}</p>
<ul class="github-accounts">{{range .Owners}}<li><strong>{{.Login}}</strong><span>✓ Installed on GitHub</span></li>{{end}}</ul>
{{else}}<p>Choose your personal account or an organisation you own, then select the repositories Quince can access. GitHub will bring you back here.</p>{{end}}
{{if .Partial}}<p role="alert">GitHub couldn’t verify every installation. <a href="./">Try again</a></p>{{end}}
{{if .Unavailable}}<p>Some installations are already linked to another Quince account. Ask the current owner to disconnect them first.</p>{{end}}
{{if .Owners}}<p><a href="https://github.com/apps/{{.Slug}}/installations/new">Install on another organisation</a></p>
<form method="post" action="{{.Destination}}/connect"><input type="hidden" name="ticket" value="{{.Ticket}}"><button>Continue to Amp</button></form>
{{else}}<a class="button primary" href="https://github.com/apps/{{.Slug}}/installations/new">Install Quince on GitHub</a>{{end}}
<form class="setup-secondary" method="post" action="{{if .Local}}/logout{{else}}logout{{end}}"><button>Sign out{{if not .Local}} of setup{{end}}</button></form>
{{else if and .Local (eq .Step "connect")}}<small>Set up Quince · 2 of 3</small><h1>Connect Amp</h1>
<p>A workspace admin can create a dedicated service account for Quince.</p>
<ol class="amp-steps">
<li>Open <a href="https://ampcode.com/workspace/service-accounts" target="_blank" rel="noreferrer">Amp Service Accounts ↗</a> and create an account.
<dl><div><dt>Name</dt><dd>Quince</dd></div><div><dt>Members Can Drive Threads</dt><dd>Off</dd></div><div><dt>GitHub and secrets</dt><dd>None</dd></div><div><dt>Model</dt><dd>Default</dd></div></dl></li>
<li>For projectless reviews, check that the account inherits Quince from workspace MCP servers. If missing, add this site’s <code>/mcp</code> URL with <strong>Amp Workload Identity</strong>. Leave unrelated integrations off.</li>
<li>Choose <strong>⋮ → Create Access Token</strong>. Allow only thread creation, metadata read and write, and contents read.
<details {{if .Error}}open{{end}}><summary>Show the four permissions</summary>
<ul><li><code>amp.api:threads:write</code></li><li><code>amp.api:threads.meta:read</code></li><li><code>amp.api:threads.meta:write</code></li><li><code>amp.api:threads.contents:read</code></li></ul>
<small>These apply to every thread the account can access. Leave all other permissions off.</small></details></li>
<li>Paste the token below.{{if not .Beta}} <details><summary>Using mapped Amp projects?</summary>Use a full-access service account key instead.</details>{{end}}</li>
</ol>
{{if eq .Status 502}}<p class="error" role="alert">GitHub couldn’t confirm ownership. Enter your key again to retry.</p>{{else if .Error}}<p class="error" role="alert">We didn’t save your key: {{.Error}}.</p>{{end}}
<form method="post" action="/setup/token" autocomplete="off">
<input type="hidden" name="ticket" value="{{.Ticket}}">
<label for="name">Account name in Quince</label><input id="name" name="name" required pattern="[A-Za-z0-9][A-Za-z0-9_.\-]{0,99}" value="quince" spellcheck="false">
<label for="token">Service account token{{if not .Beta}} or key{{end}}</label><input type="password" name="token" id="token" required autocomplete="new-password" aria-describedby="token-help"><p id="token-help">Starts with <code>amp_pat_</code>{{if not .Beta}} or <code>sgamp_sa_</code>{{end}}. Quince stores it encrypted.</p>
<button>Connect Amp</button></form>
<a class="button setup-secondary" href="/repositories">Use a saved account</a>
{{else if eq .Step "saved"}}<small>Key saved · {{.Credential}}</small><h1>Amp connected</h1><p>Choose which repositories to review. Existing reviews haven’t changed.</p><a class="button primary" href="/repositories?account={{.Credential}}">Choose repositories</a>
{{else if eq .Step "connect"}}<h1>Connect Amp</h1>
{{if eq .Status 502}}<p role="alert">GitHub couldn’t confirm ownership. We didn’t save your token. Enter it again to retry.</p>{{end}}
<p>Only an Amp workspace admin can create this token. Setup won’t start reviews or spend credits.</p>
<ol class="amp-steps">
<li>Open <a href="https://ampcode.com/workspace/service-accounts" target="_blank" rel="noreferrer">Amp Service Accounts ↗</a> and find the dedicated account for Quince.</li>
<li>Choose <strong>⋮ → Create Access Token…</strong></li>
<li>Select only the three permissions below. They let Quince start and read review threads.
<ul>{{range .Scopes}}<li><code>{{.}}</code></li>{{end}}</ul></li>
</ol>
<form method="post" action="/connect" autocomplete="off"><input type="hidden" name="ticket" value="{{.Ticket}}"><label for="token">Service account token</label><input type="password" name="token" id="token" required autocomplete="off" aria-describedby="token-help"><p id="token-help">Don’t use a personal token or a full-access key.</p><button>Check and save token</button></form>
{{else if eq .Step "pending"}}<h1>Pending verification</h1><p>Your GitHub accounts are linked. Ask your workspace admin to confirm the Amp account ({{.Actor}}), billing workspace, project ID and source repository. This connection won’t run reviews.</p><a href="{{.Destination}}">Manage GitHub accounts</a>
{{else if eq .Step "conflict"}}<h1>Connection changed</h1><p>Another setup finished first. Check your GitHub accounts before continuing.</p><a href="{{.Destination}}">Check GitHub accounts</a>
{{else if eq .Step "invalid"}}<h1>Couldn’t verify Amp</h1><p>We didn’t save your token. Check that it belongs to the service account set up for Quince and has exactly the three permissions listed during setup.</p><a href="{{.Destination}}">Restart setup</a>
{{else if eq .Step "unavailable"}}<h1>GitHub unavailable</h1><p>Couldn’t check your installations. Try again in a moment.</p><a href="{{.Destination}}/">Try again</a> · <a href="{{.Destination}}/login">Sign in again</a>
{{else}}<h1>Connection unavailable</h1><p>Restart setup and check that you’re signed in with the right GitHub account.</p>{{end}}
<p class="setup-secondary"><a href="https://github.com/lox/quince/blob/main/docs/customer-guide.md" target="_blank" rel="noreferrer">Data handling and setup help ↗</a></p>
</main></div></body></html>`))
