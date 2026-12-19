package onboarding

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"ampcode.com/lox/quince/internal/store"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/github"
)

type claim struct {
	App, Installation, Account, User int64
	Login, Destination               string
}

func (c claim) key() string { return fmt.Sprintf("reserved/%d/%d", c.App, c.Installation) }

// GitHub logins can change without a change of ownership.
func (c claim) matches(other claim) bool {
	c.Login, other.Login = "", ""
	return c == other
}

func (c claim) reserved(ctx context.Context, db *store.Store) (bool, error) {
	data, err := db.LoadToken(ctx, c.key())
	if err != nil || data == nil {
		return false, err
	}
	var prior claim
	if err := json.Unmarshal(data, &prior); err != nil {
		return false, err
	}
	return c.matches(prior), nil
}

// Only the installation is exclusive. A tenant can reserve many installations.
func reserve(ctx context.Context, db *store.Store, c claim) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	created, err := db.Reserve(ctx, data, c.key())
	if err != nil || created {
		return err
	}
	mine, err := c.reserved(ctx, db)
	if err != nil {
		return err
	}
	if !mine {
		return errors.New("installation unavailable")
	}
	return nil
}

// Invite pins a verified GitHub user to one authenticated tenant runtime.
type Invite struct {
	Origin, RuntimeKey string
}

// Broker handles GitHub login and ownership checks without Amp credentials.
type Broker struct {
	Origin, ClientID, ClientSecret, Slug string
	AppID                                int64
	Invites                              map[int64]Invite
	Store                                *store.Store
	Client                               *http.Client
}

type session struct {
	user  int64
	token string
}

type handoff struct {
	Session string
	Claim   claim
}

// Handler serves a single broker with process-local sessions.
func (b Broker) Handler() http.Handler {
	mux := http.NewServeMux()
	var states cache[string]
	var sessions cache[session]
	var tickets, confirmations cache[handoff]
	oauth := oauth2.Config{ClientID: b.ClientID, ClientSecret: b.ClientSecret, Endpoint: github.Endpoint, RedirectURL: b.Origin + "/callback"}
	oauth.Endpoint.AuthStyle = oauth2.AuthStyleInParams
	const cookie = "__Host-quince-join"
	setCookie := func(w http.ResponseWriter, value string) {
		http.SetCookie(w, &http.Cookie{Name: cookie, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 600})
	}
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		sessions.get(cookieValue(r, cookie), true)
		verifier := oauth2.GenerateVerifier()
		state := states.put(verifier)
		if state == "" {
			http.Error(w, "Try again later", 429)
			return
		}
		setCookie(w, state)
		http.Redirect(w, r, oauth.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier)), 303)
	})
	mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		state := r.URL.Query().Get("state")
		if state == "" || cookieValue(r, cookie) != state {
			deny(w)
			return
		}
		verifier, ok := states.get(state, true)
		if !ok || r.URL.Query().Get("code") == "" {
			deny(w)
			return
		}
		ctx := context.WithValue(r.Context(), oauth2.HTTPClient, b.Client)
		token, err := oauth.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(verifier))
		if err != nil {
			deny(w)
			return
		}
		var user struct{ ID int64 }
		if readJSON(ctx, b.Client, "https://api.github.com/user", token.AccessToken, &user) != 200 || user.ID <= 0 || b.Invites[user.ID].Origin == "" {
			deny(w)
			return
		}
		key := sessions.put(session{user.ID, token.AccessToken})
		if key == "" {
			http.Error(w, "Try again later", 429)
			return
		}
		setCookie(w, key)
		http.Redirect(w, r, "/", 303)
	})
	mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) {
		sessions.get(cookieValue(r, cookie), true)
		setCookie(w, "")
		http.Redirect(w, r, "/", 303)
	})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		s, ok := sessions.get(cookieValue(r, cookie), false)
		if !ok {
			render(w, view{Step: "login"})
			return
		}
		owners, lookupErr := b.owners(r.Context(), s, 0)
		if lookupErr != nil && len(owners) == 0 {
			render(w, view{Step: "unavailable", Status: 502})
			return
		}
		reserved := make(map[int64]bool)
		for _, c := range owners {
			mine, err := c.reserved(r.Context(), b.Store)
			if err != nil {
				http.Error(w, "Cannot read reservations", 500)
				return
			}
			reserved[c.Installation] = mine
		}
		render(w, view{Step: "choose", Owners: owners, Reserved: reserved, Slug: b.Slug, Partial: lookupErr != nil})
	})
	mux.HandleFunc("POST /reserve", func(w http.ResponseWriter, r *http.Request) {
		key := cookieValue(r, cookie)
		s, ok := sessions.get(key, false)
		id, err := strconv.ParseInt(r.PostFormValue("installation"), 10, 64)
		if !ok || err != nil || id <= 0 {
			deny(w)
			return
		}
		owners, err := b.owners(r.Context(), s, id)
		if err != nil {
			render(w, view{Step: "unavailable", Status: 502})
			return
		}
		for _, c := range owners {
			if c.Installation != id {
				continue
			}
			if err := reserve(r.Context(), b.Store, c); err != nil {
				render(w, view{Step: "conflict", Status: 409})
				return
			}
			ticket := tickets.put(handoff{key, c})
			if ticket == "" {
				http.Error(w, "Try again later", 429)
				return
			}
			render(w, view{Step: "reserved", Owner: c.Login, Ticket: ticket, Destination: c.Destination})
			return
		}
		deny(w)
	})
	// Only the tenant server redeems this single-use capability. Revalidate
	// the GitHub grant after the browser handoff and before accepting a key.
	mux.HandleFunc("POST /redeem", func(w http.ResponseWriter, r *http.Request) {
		step := r.PostFormValue("step")
		pool := &confirmations
		if step == "start" || step == "existing" {
			pool = &tickets
		}
		key := r.PostFormValue("ticket")
		t, ok := pool.get(key, false)
		if !ok {
			deny(w)
			return
		}
		s, ok := sessions.get(t.Session, false)
		invite := b.Invites[s.user]
		if !ok || invite.RuntimeKey == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+invite.RuntimeKey)) != 1 {
			deny(w)
			return
		}
		owners, err := b.owners(r.Context(), s, t.Claim.Installation)
		if err != nil {
			http.Error(w, "GitHub unavailable", 502)
			return
		}
		if _, ok := pool.get(key, true); !ok {
			deny(w)
			return
		}
		if _, ok := sessions.get(t.Session, false); !ok {
			deny(w)
			return
		}
		for _, c := range owners {
			if !c.matches(t.Claim) {
				continue
			}
			var next string
			if step == "start" {
				next = confirmations.put(t)
				if next == "" {
					http.Error(w, "Try again later", 429)
					return
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(grant{c, next})
			return
		}
		deny(w)
	})
	return protect(mux, b.Origin)
}

var loginPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]{0,38}$`)

func (b Broker) owners(ctx context.Context, s session, installation int64) ([]claim, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var result []claim
	var lookupErr error
	for page := 1; page <= 10; page++ {
		var list struct {
			Installations []struct {
				ID        int64
				AppID     int64   `json:"app_id"`
				Suspended *string `json:"suspended_at"`
				Account   struct {
					ID          int64
					Login, Type string
				}
			}
		}
		path := fmt.Sprintf("https://api.github.com/user/installations?per_page=100&page=%d", page)
		if readJSON(ctx, b.Client, path, s.token, &list) != 200 {
			return result, errors.New("cannot list installations")
		}
		for _, i := range list.Installations {
			if installation != 0 && installation != i.ID {
				continue
			}
			a := i.Account
			if i.AppID != b.AppID || i.ID <= 0 || i.Suspended != nil || a.ID <= 0 || !loginPattern.MatchString(a.Login) {
				continue
			}
			switch a.Type {
			case "User":
				if a.ID != s.user {
					continue
				}
			case "Organization":
				var m struct {
					Role, State  string
					Organization struct{ ID int64 }
				}
				// Leave time for other organisations when listing choices.
				budget := 15 * time.Second
				if installation == 0 {
					budget = 3 * time.Second
				}
				membership, stop := context.WithTimeout(ctx, budget)
				status := readJSON(membership, b.Client, "https://api.github.com/user/memberships/orgs/"+a.Login, s.token, &m)
				stop()
				if status != 200 && status != 404 {
					lookupErr = errors.New("cannot check membership")
					continue
				}
				if status == 404 || m.Role != "admin" || m.State != "active" || m.Organization.ID != a.ID {
					continue
				}
			default:
				continue
			}
			result = append(result, claim{b.AppID, i.ID, a.ID, s.user, a.Login, b.Invites[s.user].Origin})
			if installation != 0 {
				return result, nil
			}
		}
		if len(list.Installations) < 100 {
			return result, lookupErr
		}
	}
	return nil, errors.New("too many installations")
}
