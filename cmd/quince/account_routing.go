package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"ampcode.com/lox/quince/internal/browserauth"
	"ampcode.com/lox/quince/internal/gateway"
)

func (r *accountRegistry) browser(w http.ResponseWriter, req *http.Request) {
	account := r.lookup(browserauth.Subject(req.Context()))
	if account == nil || account.gateway.Reviews.Deleted() {
		http.Error(w, "account unavailable", http.StatusForbidden)
		return
	}
	account.handler.ServeHTTP(w, req)
}

func (r *accountRegistry) reviewWebhook(w http.ResponseWriter, req *http.Request) {
	r.primary.gateway.Reviews.SharedWebhook(w, req, r.installationOwner)
}

func (r *accountRegistry) validate(invites map[int64]invitation) error {
	for _, invite := range invites {
		if invite.mcp != "" && invite.mcp != invite.subject && r.lookup(invite.mcp) != nil {
			return fmt.Errorf("MCP identity already owns a ledger")
		}
	}
	seen := map[int64]bool{}
	for _, a := range r.accounts() {
		for _, app := range a.gateway.Reviews.Configuration().Integrations {
			for _, i := range app.Installations {
				if seen[i.ID] {
					return fmt.Errorf("duplicate installation %d", i.ID)
				}
				seen[i.ID] = true
			}
		}
	}
	return nil
}

// The job ID locates a ledger, not a grant. ServeSource rechecks the live
// binding, thread and scoped actor, including after a process restart.
func (r *accountRegistry) source(w http.ResponseWriter, req *http.Request, user, thread string) {
	for _, a := range r.accounts() {
		s := a.gateway.Reviews
		if _, err := s.Review(req.Context(), req.PathValue("job")); err == nil {
			s.ServeSource(w, req, user, thread)
			return
		}
	}
	w.WriteHeader(403)
}

func (r *accountRegistry) workload(w http.ResponseWriter, req *http.Request) {
	// The unverified hint selects a runtime, never grants access. Its Amp
	// middleware verifies signature, audience, expiry, token use and exact user.
	raw, _ := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
	var hint struct {
		UserID string `json:"user_id"`
	}
	parts := strings.Split(raw, ".")
	if len(raw) <= 16384 && len(parts) == 3 {
		if payload, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
			_ = json.Unmarshal(payload, &hint)
		}
	}
	if hint.UserID != "" {
		for _, account := range r.accounts() {
			if account.mcp == hint.UserID && !account.gateway.Reviews.Deleted() {
				account.handler.ServeHTTP(w, req)
				return
			}
		}
	}
	w.Header().Set("WWW-Authenticate", "Bearer")
	http.Error(w, "unauthorized", 401)
}

func accountHost(origin string) (string, error) {
	canonical, err := gateway.CanonicalOrigin(origin)
	return strings.TrimPrefix(canonical, "https://"), err
}

func accountRouter(lifecycle context.Context, expectedHost string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
			if lifecycle.Err() != nil {
				http.Error(w, "draining", http.StatusServiceUnavailable)
				return
			}
			fmt.Fprintln(w, "ok")
			return
		}
		host, err := accountHost("https://" + r.Host)
		if err != nil || host != expectedHost {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		w.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}
