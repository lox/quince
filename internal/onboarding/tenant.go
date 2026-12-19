package onboarding

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"ampcode.com/lox/quince/internal/store"
)

// Tenant runs on a dedicated host with its own storage key and empty volume.
// The expected Amp ID must come from the workspace admin, never the form.
type Tenant struct {
	Origin, Registry, ActorID string
	RuntimeKey                string
	UserID                    int64
	Store                     *store.Store
	Client                    *http.Client
}

type grant struct {
	User        int64
	Destination string
	Next        string
}

const credentialKey = "pending/amp/v1"

func (a Tenant) credentialKey() string {
	if a.Origin != "" {
		return credentialKey
	}
	return fmt.Sprintf("setup/amp/v1/%d/%s", a.UserID, a.ActorID)
}

func (a Tenant) pending() view {
	return view{Step: "pending", Actor: a.ActorID, Destination: a.Registry}
}

// Handler checks the broker handoff before prompting for a scoped token.
func (a Tenant) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /connect", func(w http.ResponseWriter, r *http.Request) {
		ticket := r.PostFormValue("ticket")
		if ticket == "" {
			deny(w)
			return
		}
		body := url.Values{"ticket": {ticket}}
		start := r.Header.Get("Origin") == a.Registry
		var needsToken bool
		if start {
			saved, err := a.Store.LoadToken(r.Context(), credentialKey)
			if err != nil {
				http.Error(w, "Cannot read connection", 500)
				return
			}
			needsToken = saved == nil
			if needsToken {
				body.Set("step", "start")
			} else {
				body.Set("step", "existing")
			}
		} else if r.Header.Get("Origin") != a.Origin {
			deny(w)
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), "POST", a.Registry+"/redeem", strings.NewReader(body.Encode()))
		if err != nil {
			deny(w)
			return
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Authorization", "Bearer "+a.RuntimeKey)
		var g grant
		status := responseJSON(a.Client, req, &g)
		if status == 409 {
			render(w, view{Step: "conflict", Status: 409, Destination: a.Registry})
			return
		}
		if status == 502 {
			if start {
				render(w, view{Step: "unavailable", Status: 502, Destination: a.Registry})
			} else {
				render(w, view{Step: "connect", Status: 502, Ticket: ticket})
			}
			return
		}
		if status != 200 || g.Destination != a.Origin || g.User != a.UserID || needsToken != (g.Next != "") {
			deny(w)
			return
		}
		if start {
			if !needsToken {
				render(w, a.pending())
				return
			}
			render(w, view{Step: "connect", Ticket: g.Next})
			return
		}
		a.saveToken(w, r)
	})
	return protect(mux, a.Origin)
}

func (a Tenant) saveToken(w http.ResponseWriter, r *http.Request) {
	token := r.PostFormValue("token")
	var identity struct {
		Actor struct {
			Type, ID string
			Scopes   []string
		}
	}
	if !strings.HasPrefix(token, "amp_pat_") || readJSON(r.Context(), a.Client, "https://ampcode.com/api/v2/actor", token, &identity) != 200 || identity.Actor.Type != "user" || identity.Actor.ID != a.ActorID || !reviewScopes(identity.Actor.Scopes) {
		render(w, view{Step: "invalid", Status: 403, Destination: a.Registry})
		return
	}
	// Pending credentials have no path into the review worker's configuration.
	data, err := json.Marshal(struct {
		Actor, Token string
	}{a.ActorID, token})
	if err != nil {
		http.Error(w, "Cannot prepare connection", 500)
		return
	}
	created, err := a.Store.Reserve(r.Context(), data, a.credentialKey())
	if err != nil {
		http.Error(w, "Cannot save connection", 500)
		return
	}
	if !created {
		render(w, view{Step: "conflict", Status: 409, Destination: a.Registry})
		return
	}
	render(w, a.pending())
}

var requiredScopes = []string{"amp.api:threads.contents:read", "amp.api:threads.meta:read", "amp.api:threads:write"}

func reviewScopes(scopes []string) bool {
	slices.Sort(scopes)
	return slices.Equal(scopes, requiredScopes)
}
