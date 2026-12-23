package gateway

import (
	"cmp"
	_ "embed"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"ampcode.com/lox/quince/internal/reviews"
)

//go:embed workspace.html
var workspaceHTML string

type assignment struct {
	Before, After reviews.Repository
	Matches       []string
}

func (a assignment) Scope() string {
	switch {
	case a.After.SkipPR:
		return "trunk"
	case a.After.Trunk:
		return "both"
	default:
		return "pr"
	}
}

type workspace struct {
	Beta                                         bool
	Tab, Revision, Error, Account, Action, Owner string
	App                                          reviews.Integration
	Accounts                                     []string
	Projectless                                  map[string]bool
	NeedsPrivate                                 []string
	Pending                                      []reviews.Pending
	Rows                                         map[string]reviews.Repository
	Discovered                                   map[string]reviews.Repository
	Public                                       map[string]bool
	RequestedVisibility                          string
	RequestedAction                              string
	Usage                                        map[string]int
	Overrides                                    map[string]int
	Default, NewAccount                          string
	ChooseProjectless                            bool
	SelectedOn, SelectedOff                      int
	Enabled                                      int
	Changes                                      []assignment
	Matched, Ambiguous, Missing, Indexed         int
	TurningOn                                    int
	HasPR                                        bool
	LocalOrigin                                  string
	LocalInstallation                            int64
	LocalRepo                                    reviews.Repository
	PairCode, PairThread                         string
	Protection                                   *reviews.UnprotectedBranchError
	Feedback                                     string
	Blocked, Saved, Discover                     bool
}

func (g *Gateway) workspacePage(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if g.Reviews == nil || g.cfg.Demo {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	c, rev := g.Reviews.Snapshot()
	q := r.URL.Query()
	v := workspace{
		Beta:    g.Reviews.ScopedOnly(),
		Default: c.DefaultCredential, Overrides: map[string]int{},
		Tab: strings.TrimPrefix(r.URL.Path, "/"), Revision: rev,
		Accounts: slices.Sorted(maps.Keys(c.Credentials)),
		Rows:     map[string]reviews.Repository{}, Usage: map[string]int{},
		Saved: q.Get("saved") == "1" && r.Method == http.MethodGet,
	}
	v.Projectless = map[string]bool{}
	var scoped []string
	for _, name := range v.Accounts {
		v.Projectless[name] = g.Reviews.ProjectlessAccount(name)
		if v.Projectless[name] {
			scoped = append(scoped, name)
		}
	}
	// Never choose a payer by alphabetical order.
	switch {
	case v.Projectless[v.Default] || len(scoped) == 0:
		v.NewAccount = v.Default
	case len(scoped) == 1:
		v.NewAccount = scoped[0]
	default:
		v.ChooseProjectless = true
	}
	for _, app := range c.Integrations {
		v.App = app
	}
	id := v.App.ID
	for _, i := range v.App.Installations {
		if v.Tab == "connections" && i.Owner == q.Get("disconnect") {
			v.Owner = i.Owner
			v.Blocked = v.Blocked || slices.ContainsFunc(i.Repositories, func(r reviews.Repository) bool { return r.Enabled })
		}
		for _, repo := range i.Repositories {
			repo.ExecutionCredential = repo.Account(i)
			v.Rows[repo.Name] = repo
			if v.Tab == "repositories" && v.Beta && repo.Name == q.Get("local") && repo.Trunk && (repo.Enabled || repo.LocalUser != "") {
				v.LocalRepo, v.LocalInstallation = repo, i.ID
				v.LocalOrigin = strings.TrimSuffix(g.cfg.BaseURL, "/")
			}
			if !repo.UseDefault {
				v.Overrides[repo.ExecutionCredential]++
			}
			if repo.Enabled {
				v.Usage[repo.ExecutionCredential]++
				v.Enabled++
			}
		}
	}
	if v.Tab == "connections" {
		for _, action := range []string{"default", "remove", "replace"} {
			if slices.Contains(v.Accounts, q.Get(action)) {
				v.Action, v.Account = action, q.Get(action)
				break
			}
		}
		if v.Action == "default" && r.Method == http.MethodGet {
			matches, err := g.Reviews.ProjectMatches(r.Context(), v.Account, slices.Collect(maps.Keys(v.Rows)))
			if err != nil {
				v.Error = err.Error()
			} else {
				for _, name := range slices.Sorted(maps.Keys(v.Rows)) {
					row := v.Rows[name]
					if row.UseDefault {
						v.addChange(row, row, matches[name])
					}
				}
			}
		}
	}
	if r.Method == http.MethodPost {
		if parseForm(w, r, 1<<20) != nil || id == "" || r.PostForm.Get("revision") != rev {
			v.Error = "Configuration changed or the form expired. Reload before trying again."
		} else if err := g.changeWorkspace(r, &v); err != nil {
			v.Error = err.Error()
			if protection, ok := errors.AsType[*reviews.UnprotectedBranchError](err); ok && len(v.Changes) > 0 {
				v.Protection = protection
			} else {
				v.Changes = nil
			}
		} else if g.Reviews.Deleted() {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		} else if v.Feedback != "" {
			http.Redirect(w, r, "/repositories?feedback="+url.QueryEscape(v.Feedback), http.StatusSeeOther)
			return
		} else if len(v.Changes) == 0 && v.PairThread == "" {
			dest := r.URL.Path + "?saved=1"
			if r.PostForm.Get("local") == "approve" {
				dest += "&local=" + url.QueryEscape(v.LocalRepo.Name)
			}
			http.Redirect(w, r, dest, http.StatusSeeOther)
			return
		}
	} else if v.Tab == "repositories" && id != "" && v.LocalRepo.Name == "" {
		if repo := v.Rows[q.Get("feedback")]; repo.Enabled && repo.Trunk && repo.TrunkRef != "" {
			v.Feedback = repo.Name
		}
		v.Owner = q.Get("owner")
		if slices.Contains(v.Accounts, q.Get("account")) {
			v.Account = q.Get("account")
		}
		v.Pending = g.Reviews.Pending(id)
		if q.Get("discover") == "1" {
			// The background request needs new rows and visibility for saved rows.
			base := r.Header.Get("X-Quince-Revision")
			if base != "" && base != rev {
				http.Error(w, "Settings changed", http.StatusConflict)
				return
			}
			repos, err := g.Reviews.InstallationRepositories(r.Context(), id)
			if err != nil {
				v.Error = "GitHub could not list every account. Some repositories may be missing."
			}
			v.Discovered = map[string]reviews.Repository{}
			v.Public = map[string]bool{}
			account := cmp.Or(v.Account, v.NewAccount)
			for _, repo := range repos {
				name := repo.Name
				if repo.Public {
					v.Public[name] = true
				}
				if _, ok := v.Rows[name]; !ok {
					v.Discovered[name] = reviews.Repository{Name: name, ExecutionCredential: account, UseDefault: account != "" && account == v.Default}
				}
			}
			if base != "" {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				if v.Error != "" {
					w.Header().Set("X-Quince-Incomplete", "1")
				}
				v.Rows = v.Discovered
				if err := page.ExecuteTemplate(w, "repository-discovery", v); err != nil {
					slog.Error("render repositories", "error", err)
				}
				return
			}
			maps.Copy(v.Rows, v.Discovered)
		} else {
			v.Discover = len(v.App.Installations) > 0
		}
	}
	if v.Error != "" && r.Method == http.MethodPost {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
	}
	g.render(w, r, map[string]any{"Workspace": v, "Tab": v.Tab, "Start": start})
}

func (g *Gateway) changeWorkspace(r *http.Request, v *workspace) error {
	f := r.PostForm
	in := &v.App
	switch v.Tab {
	case "connections":
		if f.Get("delete") == "DELETE" {
			return g.Reviews.DeleteCustomer(r.Context(), v.Revision)
		}
		switch v.Action {
		case "default":
			if f.Get("billing") != "on" {
				return errors.New("confirm the new default account and review costs")
			}
			projects := map[string]string{}
			for name, row := range v.Rows {
				if row.UseDefault {
					projects[name] = f.Get("project:" + name)
				}
			}
			return g.Reviews.SetDefault(r.Context(), v.Account, projects, v.Revision)
		case "remove":
			if f.Get("remove") != v.Account {
				return errors.New("confirm which account to remove")
			}
			return g.Reviews.RemoveServiceKey(r.Context(), v.Account, v.Revision)
		}
		if v.Owner != "" {
			if v.Account != "" || f.Get("disconnect") != v.Owner || v.Blocked {
				return errors.New("check the GitHub account and disable reviews before disconnecting")
			}
			in.Installations = slices.DeleteFunc(in.Installations, func(i reviews.Installation) bool { return i.Owner == v.Owner })
			break
		}
		if v.Account == "" || f.Get("billing") != "on" {
			return errors.New("confirm the account and review costs before replacing its key")
		}
		return g.Reviews.ReplaceServiceKey(r.Context(), *in, v.Account, f.Get("key"), v.Revision)
	case "settings":
		switch f.Get("action") {
		case "pause":
			in.Enabled = false
		case "resume":
			if f.Get("billing") != "on" {
				return errors.New("confirm review costs before resuming")
			}
			in.Enabled = true
		case "defaults":
			in.FailOn, in.Visibility = f.Get("severity"), f.Get("visibility")
			in.TimeoutMinutes, _ = strconv.Atoi(f.Get("minutes"))
		default:
			return errors.New("unknown settings change")
		}
	case "repositories":
		if f.Has("local_user") {
			return errors.New("use a pairing code from Amp instead")
		}
		if action := f.Get("local"); action != "" {
			repo := v.LocalRepo.Name
			if repo == "" || repo != f.Get("repository") {
				return errors.New("open Local reviews for the repository first")
			}
			v.PairCode = strings.ToUpper(strings.TrimSpace(f.Get("code")))
			switch action {
			case "check":
				var err error
				v.PairThread, err = g.Reviews.PairingThread(v.LocalInstallation, repo, v.PairCode)
				return err
			case "approve":
				if v.PairCode == "" {
					return errors.New("enter the code from Amp")
				}
				return g.Reviews.SetLocalReviewer(r.Context(), v.Revision, repo, v.PairCode, f.Get("thread"))
			case "disconnect":
				return g.Reviews.SetLocalReviewer(r.Context(), v.Revision, repo, "", "")
			default:
				return errors.New("unknown pairing action")
			}
		}
		if repo := f.Get("ignore"); repo != "" {
			return g.Reviews.IgnorePending(r.Context(), in.ID, repo, v.Revision)
		}
		if err := g.assignRepositories(r, v); err != nil {
			return err
		}
		if f.Get("step") != "confirm" {
			return nil
		}
	default:
		return errors.New("unknown change")
	}
	if err := g.Reviews.SaveWorkspace(r.Context(), *in, nil, v.Revision); err != nil {
		return err
	}
	if len(v.Changes) == 1 {
		change := v.Changes[0]
		if change.After.Enabled && change.After.Trunk && !(change.Before.Enabled && change.Before.Trunk) {
			v.Feedback = change.After.Name
		}
	}
	v.Changes = nil
	return nil
}

// Rebuild both preview and commit from the same saved policy. Never accept
// installation IDs, sibling rows or the previous assignment from a form.
func (g *Gateway) assignRepositories(r *http.Request, v *workspace) error {
	f := r.PostForm
	names := f["repository"]
	// Preview only the rows offered last time, even if project access changed.
	subset := f.Get("step") == "matched"
	if subset {
		names = f["matched"]
	}
	if name := f.Get("edit"); name != "" {
		names = []string{name}
	}
	if len(names) == 0 || len(names) > 2000 {
		return errors.New("select repositories to edit")
	}
	v.Account = f.Get("account")
	if f.Get("step") == "back" {
		v.RequestedAction = f.Get("action")
	}
	initial := f.Get("step") == ""
	suggest := initial && v.Account == "" && !slices.ContainsFunc(names, func(name string) bool { return v.Rows[name].Name != "" })
	v.ChooseProjectless = suggest && v.ChooseProjectless
	if suggest {
		v.Account = v.NewAccount
	}
	if initial && v.Account != "" && v.Account == v.Default {
		v.Account = "" // Inherit rather than pin the default suggested by setup or discovery.
	}
	if initial && v.Account == "" && len(names) == 1 && !v.Rows[names[0]].UseDefault {
		v.Account = v.Rows[names[0]].ExecutionCredential
	}
	preview := f.Get("step") == "preview" || subset
	confirm := f.Get("step") == "confirm"
	var matches map[string][]string
	if preview || confirm {
		v.Action = f.Get("action")
		switch v.Action {
		case "enable", "assign":
			if confirm && f.Get("billing") != "on" {
				return errors.New("confirm review charges before saving")
			}
			matches = map[string][]string{}
			for _, name := range names {
				row := v.Rows[name]
				if v.Action == "assign" && row.ExecutionCredential == v.Payer() && row.Project != "" && !v.Projectless[v.Payer()] {
					// Changing inheritance alone keeps the saved binding, even if the project is archived.
					matches[name] = []string{row.Project}
				}
			}
			if len(matches) != len(names) {
				listed, err := g.Reviews.ProjectMatches(r.Context(), v.Payer(), names)
				if err != nil {
					return err
				}
				v.Indexed = len(listed)
				for name, projects := range listed {
					if _, saved := matches[name]; !saved {
						matches[name] = projects
					}
				}
			}
		case "disable":
		default:
			return errors.New("choose whether to enable reviews")
		}
	}
	seen := map[string]bool{}
	for _, name := range names {
		owner, _, _ := strings.Cut(name, "/")
		n := slices.IndexFunc(v.App.Installations, func(i reviews.Installation) bool { return i.Owner == owner })
		if n < 0 || seen[name] {
			return errors.New("select distinct repositories from connected GitHub accounts")
		}
		seen[name] = true
		i := &v.App.Installations[n]
		before := v.Rows[name]
		after := before
		after.Name = name
		if preview || confirm {
			after.Enabled = v.Action == "enable" || v.Action == "assign" && before.Enabled
			if v.Action != "disable" {
				if after.Enabled && !before.Enabled {
					v.TurningOn++
				}
				after.ExecutionCredential, after.UseDefault = v.Payer(), v.Account == ""
				after.Project = f.Get("project:" + name)
				if confirm && !slices.Contains(matches[name], after.Project) {
					return errors.New("Amp project match changed. Review your selection again")
				}
				if len(matches[name]) == 1 {
					after.Project = matches[name][0]
				}
			} else if before.Name == "" {
				return errors.New("unconfigured repositories are already off")
			}
		}
		if len(names) == 1 && !subset && v.Action != "disable" && (preview || confirm || f.Get("step") == "back") {
			after.FailOn, after.Visibility = f.Get("severity"), f.Get("visibility")
			after.TimeoutMinutes, _ = strconv.Atoi(f.Get("minutes"))
			// Bulk edits and older forms leave each repository's triggers intact.
			if scope := f.Get("scope"); scope != "" {
				switch scope {
				case "pr", "both", "trunk":
					after.Trunk = scope != "pr"
					after.SkipPR = scope == "trunk"
					if !after.Trunk {
						after.LocalUser = ""
					}
				default:
					return errors.New("choose a valid review scope")
				}
			}
		}
		// Back must restore the owner's choice, not a projectless-only override.
		if len(names) == 1 {
			v.RequestedVisibility = after.Visibility
		}
		if before.Name == "" && after.Project == reviews.Projectless && after.Visibility == "" && v.App.Visibility != "private" {
			after.Visibility = "private"
		}
		if confirm {
			k := slices.IndexFunc(i.Repositories, func(row reviews.Repository) bool { return row.Name == name })
			if k < 0 {
				i.Repositories = append(i.Repositories, after)
			} else {
				i.Repositories[k] = after
			}
		}
		v.addChange(before, after, matches[name])
	}
	return nil
}

func (v workspace) Available() int { return v.Matched + v.Ambiguous }

func (v workspace) Payer() string { return cmp.Or(v.Account, v.Default) }

func (v *workspace) addChange(before, after reviews.Repository, matches []string) {
	if before.Enabled {
		v.SelectedOn++
	} else {
		v.SelectedOff++
	}
	if v.Action != "" && v.Action != "disable" {
		v.HasPR = v.HasPR || !after.SkipPR
		if v.Projectless[v.Payer()] && cmp.Or(after.Visibility, v.App.Visibility) != "private" {
			v.NeedsPrivate = append(v.NeedsPrivate, after.Name)
		}
		switch len(matches) {
		case 0:
			v.Missing++
		case 1:
			v.Matched++
		default:
			v.Ambiguous++
		}
	}
	v.Changes = append(v.Changes, assignment{Before: before, After: after, Matches: matches})
}
