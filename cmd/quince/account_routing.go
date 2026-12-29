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
	"ampcode.com/lox/quince/internal/reviews"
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

// The job ID locates a ledger, not a grant. ServeSource rechecks the live
// binding, thread and scoped actor, including after a process restart.
func (r *accountRegistry) source(w http.ResponseWriter, req *http.Request, user, thread string) {
	s := r.owner(r.primary.store.ReviewOwner(req.Context(), req.PathValue("job")))
	if s == nil {
		w.WriteHeader(403)
		return
	}
	s.ServeSource(w, req, user, thread)
}

func (r *accountRegistry) readSource(ctx context.Context, user, thread string, req reviews.SourceRequest) (reviews.SourcePage, error) {
	for _, account := range r.accounts() {
		s := account.gateway.Reviews
		if id := s.SourceReview(ctx, thread); id != "" {
			return s.ReadSource(ctx, id, user, thread, req)
		}
	}
	return reviews.SourcePage{}, reviews.ErrSourceDenied
}

func (r *accountRegistry) workload(verifier *gateway.AmpVerifier) http.Handler {
	reviewer := verifier.ReviewerMCP(r.readSource)
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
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
		if a := r.lookup(hint.UserID); a != nil && a.mcp != "" && !a.gateway.Reviews.Deleted() {
			a.handler.ServeHTTP(w, req)
			return
		}
		reviewer.ServeHTTP(w, req)
	})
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
