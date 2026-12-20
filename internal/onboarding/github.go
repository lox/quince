package onboarding

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"ampcode.com/lox/quince/internal/reviews"
	"ampcode.com/lox/quince/internal/store"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/github"
)

type claim struct {
	App, Installation, Account, User int64
	Login, Destination               string
}

// Only the local owner can attach confirmed installations to a provisioned App.
// An empty installation grants no repository approval or spending authority.
func (b Broker) connectOwners(ctx context.Context, service *reviews.Service, owners []claim) (string, error) {
	c, revision := service.Snapshot()
	for _, app := range c.Integrations {
		if app.AppID != b.AppID {
			continue
		}
		count := len(app.Installations)
		for _, owner := range owners {
			if n := slices.IndexFunc(app.Installations, func(i reviews.Installation) bool { return i.ID == owner.Installation }); n >= 0 {
				if app.Installations[n].OwnerID != owner.Account || !strings.EqualFold(app.Installations[n].Owner, owner.Login) {
					return "", errors.New("GitHub account changed")
				}
				continue
			}
			if slices.ContainsFunc(app.Installations, func(i reviews.Installation) bool { return strings.EqualFold(i.Owner, owner.Login) }) {
				return "", errors.New("remove the old installation in GitHub App settings before reconnecting")
			}
			app.Installations = append(app.Installations, reviews.Installation{ID: owner.Installation, Owner: owner.Login, OwnerID: owner.Account})
		}
		if len(app.Installations) > count {
			return app.ID, service.SaveWorkspace(ctx, app, nil, revision)
		}
		return app.ID, nil
	}
	return "", nil
}

func (c claim) key() string { return fmt.Sprintf("reserved/%d/%d", c.App, c.Installation) }

// GitHub logins can change without a change of ownership.
func (c claim) matches(other claim) bool {
	c.Login, other.Login = "", ""
	return c == other
}

var errClaimed = errors.New("installation unavailable")

func (c claim) linked(ctx context.Context, db *store.Store) (bool, error) {
	data, err := db.LoadToken(ctx, c.key())
	if err != nil || data == nil {
		return false, err
	}
	var prior claim
	if err := json.Unmarshal(data, &prior); err != nil {
		return false, err
	}
	if !c.matches(prior) {
		return false, errClaimed
	}
	return true, nil
}

// Only the installation is exclusive. A tenant can reserve many installations.
func reserve(ctx context.Context, db *store.Store, owners ...claim) error {
	// Each insert conflict means another immutable link was committed. Recheck
	// ownership and retry only the remaining subset for the same tenant.
	for {
		newLinks := make(map[string][]byte)
		for _, c := range owners {
			linked, err := c.linked(ctx, db)
			if err != nil {
				return err
			}
			if linked {
				continue
			}
			data, err := json.Marshal(c)
			if err != nil {
				return err
			}
			newLinks[c.key()] = data
		}
		if len(newLinks) == 0 {
			return nil
		}
		created, err := db.ReserveAll(ctx, newLinks)
		if err != nil || created {
			return err
		}
	}
}

// Invite pins a verified GitHub user to one authenticated tenant runtime.
type Invite struct {
	Origin, RuntimeKey string
}

// Broker handles GitHub login and ownership checks without Amp credentials.
type Broker struct {
	// Production resolves a verified GitHub ID to its customer account.
	Customer                             func(context.Context, int64) (string, *reviews.Service, error)
	InstallationOwner                    func(int64) *reviews.Service
	Origin, ClientID, ClientSecret, Slug string
	AppID                                int64
	Invites                              map[int64]Invite
	Store                                *store.Store
	Client                               *http.Client
}

type session struct {
	service *reviews.Service
	user    int64
	token   string
	state   string
}

type handoff struct {
	Session string
	Claims  map[int64]claim
}

// Keep one chooser per session. A refresh must not consume another slot.
func chooserTicket(tickets *cache[handoff], session string, shown map[int64]claim) string {
	tickets.mu.Lock()
	defer tickets.mu.Unlock()
	for key, item := range tickets.entries {
		if item.value.Session != session {
			continue
		}
		if len(shown) > 0 && item.expires.After(time.Now()) && maps.Equal(item.value.Claims, shown) {
			return key
		}
		delete(tickets.entries, key)
	}
	if len(shown) == 0 {
		return ""
	}
	return tickets.putLocked(handoff{session, shown})
}

// Handler serves a single broker with process-local sessions.
func (b Broker) Handler() http.Handler {
	return b.handler("", new(cache[session]))
}

// OwnerSetup shares the dashboard's GitHub login for ten minutes. Only an
// opaque handle leaves the server, never the GitHub access token.
type OwnerSetup struct {
	http.Handler
	broker   Broker
	sessions cache[session]
}

func (b Broker) OwnerHandler() *OwnerSetup {
	const prefix = "/setup"
	s := &OwnerSetup{broker: b}
	s.Handler = http.StripPrefix(prefix, b.handler(prefix, &s.sessions))
	return s
}

const cookie = "__Host-quince-join"

func setCookie(w http.ResponseWriter, value string) {
	http.SetCookie(w, &http.Cookie{Name: cookie, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 600})
}

func (s *OwnerSetup) Logout(w http.ResponseWriter, r *http.Request, pending, current string) {
	s.sessions.get(cookieValue(r, cookie), true)
	// The browser may still be waiting for the replacement setup cookie.
	if pending != "" || current != "" {
		s.sessions.mu.Lock()
		maps.DeleteFunc(s.sessions.entries, func(_ string, e entry[session]) bool { return e.value.state == pending || e.value.state == current })
		s.sessions.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: cookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
}

type verifiedLogin struct {
	Subject    string
	NeedsSetup bool
	Name       string
	session    session
}

// Verify resolves only identities returned by GitHub and admitted by verify.
func (s *OwnerSetup) Verify(ctx context.Context, token string) (verifiedLogin, int) {
	u, status := s.broker.verify(ctx, token)
	if status == 200 {
		id, service, err := s.broker.Customer(ctx, u.session.user)
		if err != nil {
			return verifiedLogin{}, 503
		}
		if service.Deleted() {
			return verifiedLogin{}, 403
		}
		u.Subject, u.session.service = id, service
		u.NeedsSetup = service.ScopedOnly() && len(service.Configuration().Credentials) == 0
	}
	return u, status
}

// MatchGrant prevents mixing setup and dashboard cookies from different logins.
func (s *OwnerSetup) MatchGrant(r *http.Request, grant string) bool {
	u, ok := s.sessions.get(cookieValue(r, cookie), false)
	return !ok || u.state == grant && !u.service.Deleted()
}

func (b Broker) verify(ctx context.Context, token string) (verifiedLogin, int) {
	var user struct {
		ID    int64
		Login string
	}
	if readJSON(ctx, b.Client, "https://api.github.com/user", token, &user) != 200 || user.ID <= 0 {
		return verifiedLogin{}, http.StatusBadGateway
	}
	if b.Customer == nil && b.Invites[user.ID].Origin == "" {
		return verifiedLogin{}, http.StatusForbidden
	}
	if !loginPattern.MatchString(user.Login) {
		user.Login = ""
	}
	return verifiedLogin{Name: user.Login, session: session{user: user.ID, token: token}}, http.StatusOK
}

func (s *OwnerSetup) Login(w http.ResponseWriter, r *http.Request, user verifiedLogin, state string) bool {
	user.session.state = state
	if !user.start(w, &s.sessions) {
		return false
	}
	s.sessions.get(cookieValue(r, cookie), true)
	return true
}

func (user verifiedLogin) start(w http.ResponseWriter, sessions *cache[session]) bool {
	key := sessions.put(user.session)
	if key == "" {
		return false
	}
	// Drop the token even when no subsequent login triggers cache cleanup.
	time.AfterFunc(10*time.Minute, func() { sessions.get(key, true) })
	setCookie(w, key)
	return true
}

func (b Broker) handler(prefix string, sessions *cache[session]) http.Handler {
	local := prefix != ""
	// Only setup can add installations. Serialize the ownership check and
	// ledger commit; disconnect simply removes the durable claim.
	var claims sync.Mutex
	available := func(s session, id int64) bool {
		owner := b.InstallationOwner(id)
		return owner == nil || owner == s.service
	}
	mux := http.NewServeMux()
	var tickets, confirmations cache[handoff]
	if !local {
		var states cache[string]
		oauth := oauth2.Config{ClientID: b.ClientID, ClientSecret: b.ClientSecret, Endpoint: github.Endpoint, RedirectURL: b.Origin + prefix + "/callback"}
		oauth.Endpoint.AuthStyle = oauth2.AuthStyleInParams
		signOut := func(r *http.Request) {
			key := cookieValue(r, cookie)
			sessions.get(key, true)
			chooserTicket(&tickets, key, nil)
		}
		mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
			signOut(r)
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
			user, status := b.verify(ctx, token.AccessToken)
			if status != http.StatusOK || !user.start(w, sessions) {
				deny(w)
				return
			}
			http.Redirect(w, r, prefix+"/", 303)
		})
		mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) {
			signOut(r)
			setCookie(w, "")
			http.Redirect(w, r, prefix+"/", 303)
		})
	} else {
		mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/auth/github/login?setup=1", 303) })
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		// GitHub's setup URL points here. Never trust an installation_id in the redirect.
		key := cookieValue(r, cookie)
		s, ok := sessions.get(key, false)
		if !ok {
			render(w, view{Step: "login"})
			return
		}
		owners, lookupErr := b.owners(r.Context(), s, nil)
		if lookupErr != nil && len(owners) == 0 {
			render(w, view{Step: "unavailable", Status: 502, Destination: b.Origin + prefix})
			return
		}
		v := view{Step: "choose", Local: local, Slug: b.Slug, Partial: lookupErr != nil, Destination: b.Invites[s.user].Origin}
		if local {
			v.Destination = b.Origin + prefix
		}
		shown := make(map[int64]claim)
		for _, c := range owners {
			var err error
			if !local {
				_, err = c.linked(r.Context(), b.Store)
			} else if !available(s, c.Installation) {
				err = errClaimed
			}
			if errors.Is(err, errClaimed) {
				v.Unavailable = true
				continue
			}
			if err != nil {
				http.Error(w, "Cannot read connections", 500)
				return
			}
			shown[c.Installation] = c
			v.Owners = append(v.Owners, c)
		}
		v.Ticket = chooserTicket(&tickets, key, shown)
		if len(shown) > 0 && v.Ticket == "" {
			http.Error(w, "Try again later", 429)
			return
		}
		render(w, v)
	})
	// Revalidate both before linking and before accepting a credential.
	redeem := func(w http.ResponseWriter, r *http.Request) {
		step := r.PostFormValue("step")
		if local {
			step = ""
			if r.URL.Path == "/connect" {
				step = "start"
			}
		}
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
		if !ok {
			deny(w)
			return
		}
		if local {
			if r.Header.Get("Origin") != b.Origin || cookieValue(r, cookie) != t.Session {
				deny(w)
				return
			}
		} else if invite.RuntimeKey == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+invite.RuntimeKey)) != 1 {
			deny(w)
			return
		}
		owners, err := b.owners(r.Context(), s, t.Claims)
		if err != nil {
			if local {
				if step == "start" {
					render(w, view{Step: "unavailable", Status: 502, Destination: b.Origin + prefix})
				} else {
					render(w, view{Step: "connect", Status: 502, Ticket: key, Local: true, Beta: s.service.ScopedOnly()})
				}
				return
			}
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
		if len(owners) != len(t.Claims) {
			deny(w)
			return
		}
		// Even a rename changes what the user saw on the confirmation page.
		verified := make(map[int64]bool)
		for _, c := range owners {
			if verified[c.Installation] || c != t.Claims[c.Installation] {
				deny(w)
				return
			}
			verified[c.Installation] = true
		}
		target := s.service
		if local {
			claims.Lock()
			for _, c := range owners {
				if !available(s, c.Installation) {
					err = errClaimed
					break
				}
			}
			// A token form left open during disconnect must never reconnect it.
			if err == nil && step == "start" {
				_, err = b.connectOwners(r.Context(), target, owners)
			}
			claims.Unlock()
		} else {
			err = reserve(r.Context(), b.Store, owners...)
		}
		if err != nil {
			if errors.Is(err, errClaimed) {
				http.Error(w, "Connection changed", 409)
			} else {
				http.Error(w, "Cannot save connections", 500)
			}
			return
		}

		if local && step != "start" {
			name := r.PostFormValue("name")
			if err := target.AddServiceKey(r.Context(), name, r.PostFormValue("token")); err != nil {
				render(w, view{Step: "connect", Local: true, Beta: target.ScopedOnly(), Status: 400, Ticket: confirmations.put(t), Error: err.Error()})
				return
			}
			render(w, view{Step: "saved", Credential: name})
			return
		}
		var next string
		if step == "start" {
			next = confirmations.put(t)
			if next == "" {
				http.Error(w, "Try again later", 429)
				return
			}
		}
		if local {
			render(w, view{Step: "connect", Ticket: next, Local: true, Beta: target.ScopedOnly()})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(grant{s.user, invite.Origin, next})
	}
	if !local {
		mux.HandleFunc("POST /redeem", redeem)
	} else {
		mux.HandleFunc("POST /connect", redeem)
		mux.HandleFunc("POST /token", redeem)
	}
	return protect(mux, b.Origin)
}

var loginPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]{0,38}$`)

func (b Broker) owners(ctx context.Context, s session, wanted map[int64]claim) ([]claim, error) {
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
			if _, ok := wanted[i.ID]; wanted != nil && !ok {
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
				if wanted == nil {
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
			if len(result) == len(wanted) {
				return result, nil
			}
		}
		if len(list.Installations) < 100 {
			return result, lookupErr
		}
	}
	return nil, errors.New("too many installations")
}
