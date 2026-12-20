package gateway

import (
	_ "embed"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"ampcode.com/lox/quince/internal/reviews"
)

//go:embed workspace.html
var workspaceHTML string

type assignment struct {
	Before, After reviews.Repository
	Matches       []string
}

type workspace struct {
	Tab, Revision, Error, Account, Action, Owner string
	App                                          reviews.Integration
	Apps, Accounts                               []string
	Rows                                         map[string]reviews.Repository
	Usage                                        map[string]int
	Enabled                                      int
	Changes                                      []assignment
	Blocked, Saved                               bool
}

func (g *Gateway) workspacePage(w http.ResponseWriter, r *http.Request) {
	if g.Reviews == nil || g.cfg.Demo {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	c, rev := g.Reviews.Snapshot()
	q := r.URL.Query()
	v := workspace{
		Tab: strings.TrimPrefix(r.URL.Path, "/"), Revision: rev,
		Apps: slices.Sorted(maps.Keys(c.Integrations)), Accounts: slices.Sorted(maps.Keys(c.Credentials)),
		Rows: map[string]reviews.Repository{}, Usage: map[string]int{},
		Owner: q.Get("owner"), Saved: q.Get("saved") == "1" && r.Method == http.MethodGet,
	}
	id := q.Get("app")
	if id == "" && len(v.Apps) > 0 {
		id = v.Apps[0]
	}
	v.App = c.Integrations[id]
	if id != "" && v.App.ID == "" {
		http.NotFound(w, r)
		return
	}
	for _, app := range c.Integrations {
		for _, i := range app.Installations {
			for _, repo := range i.Repositories {
				repo.ExecutionCredential = repo.Account(i)
				if repo.Enabled {
					v.Usage[repo.ExecutionCredential]++
				}
				if app.ID == id {
					v.Rows[repo.Name] = repo
					if repo.Enabled {
						v.Enabled++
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
			v.Changes = nil
		} else if len(v.Changes) == 0 {
			http.Redirect(w, r, r.URL.Path+"?app="+id+"&saved=1", http.StatusSeeOther)
			return
		}
	} else if v.Tab == "repositories" && id != "" {
		names, err := g.Reviews.InstallationRepositories(r.Context(), id)
		if err != nil {
			v.Error = "GitHub unavailable. Showing saved repositories only."
		}
		for _, name := range names {
			if _, ok := v.Rows[name]; !ok {
				v.Rows[name] = reviews.Repository{Name: name}
			}
		}
		if slices.Contains(v.Accounts, q.Get("account")) {
			v.Account = q.Get("account")
		}
	}
	if v.Error != "" && r.Method == http.MethodPost {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
	}
	g.render(w, r, map[string]any{"Workspace": v, "Tab": v.Tab})
}

func (g *Gateway) changeWorkspace(r *http.Request, v *workspace) error {
	f := r.PostForm
	in := &v.App
	switch v.Tab {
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
	v.Changes = nil
	return nil
}

// Rebuild both preview and commit from the same saved policy. Never accept
// installation IDs, sibling rows or the previous assignment from a form.
func (g *Gateway) assignRepositories(r *http.Request, v *workspace) error {
	f := r.PostForm
	names := f["repository"]
	if name := f.Get("edit"); name != "" {
		names = []string{name}
	}
	if len(names) == 0 || len(names) > 2000 {
		return errors.New("select repositories to edit")
	}
	v.Account = f.Get("account")
	preview := f.Get("step") == "preview"
	confirm := f.Get("step") == "confirm"
	var matches map[string][]string
	if preview || confirm {
		v.Action = f.Get("action")
		switch v.Action {
		case "enable":
			if confirm && f.Get("billing") != "on" {
				return errors.New("confirm review charges before saving")
			}
			var err error
			matches, err = g.Reviews.ProjectMatches(r.Context(), v.Account)
			if err != nil {
				return err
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
			after.Enabled = v.Action == "enable"
			if after.Enabled {
				after.ExecutionCredential = v.Account
				after.Project = f.Get("project:" + name)
				if preview && len(matches[name]) == 1 {
					after.Project = matches[name][0]
				}
				if confirm && !slices.Contains(matches[name], after.Project) {
					return errors.New("Amp project match changed. Review your selection again")
				}
				if len(matches[name]) == 0 {
					v.Blocked = true
				}
			} else if before.Name == "" {
				return errors.New("unconfigured repositories are already off")
			}
		}
		if len(names) == 1 && (preview || confirm || f.Get("step") == "back") {
			after.FailOn, after.Visibility = f.Get("severity"), f.Get("visibility")
			after.TimeoutMinutes, _ = strconv.Atoi(f.Get("minutes"))
		}
		if confirm {
			k := slices.IndexFunc(i.Repositories, func(row reviews.Repository) bool { return row.Name == name })
			if k < 0 {
				i.Repositories = append(i.Repositories, after)
			} else {
				i.Repositories[k] = after
			}
		}
		v.Changes = append(v.Changes, assignment{Before: before, After: after, Matches: matches[name]})
	}
	if !preview && !confirm && v.Account == "" && len(names) == 1 {
		v.Account = v.Changes[0].Before.ExecutionCredential
	}
	return nil
}
