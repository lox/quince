package gateway

import (
	"net/http"

	"ampcode.com/lox/quince/internal/reviews"
)

type deploymentSetup struct {
	Repo          reviews.Repository
	Source, Token string
	Managed       bool
	Bots          map[int64]string
	Current       reviews.Deployment
}

func (g *Gateway) deploymentSetup(w http.ResponseWriter, r *http.Request, v *workspace) {
	q := r.URL.Query()
	repo := v.Rows[q.Get("deploy")]
	if !v.App.Enabled || !repo.Enabled || !repo.Trunk || repo.ID <= 0 {
		v.Error = "Enable Main or Both before tracking deployments."
		return
	}
	setup := &deploymentSetup{Repo: repo, Source: q.Get("source")}
	v.Deploy = setup
	if r.Method == http.MethodPost {
		if parseForm(w, r, 4096) != nil || r.PostForm.Get("revision") != v.Revision {
			v.Error = "Settings changed. Reload before trying again."
			return
		}
		token, err := g.Reviews.SetReporter(r.Context(), repo.Name, repo.ID, v.Revision, r.PostForm.Get("reporter"))
		if err != nil {
			v.Error = err.Error()
			return
		}
		setup.Token = token
		return
	}
	var err error
	setup.Current, setup.Managed, err = g.Reviews.DeploymentStatus(r.Context(), repo.ID)
	if err != nil {
		v.Error = "Could not read deployment status."
		return
	}
	if !setup.Managed && repo.Reporter.Generation == "" && setup.Source == "github" {
		setup.Bots, err = g.Reviews.DeploymentBots(r.Context(), repo.Name, repo.ID)
		if err != nil {
			v.Error = err.Error()
		}
	}
}
