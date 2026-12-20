package reviews

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"ampcode.com/lox/quince/internal/store"
)

// SetDefault updates the payer and its project bindings in one revision. The
// repository set comes from saved policy, never from the submitted form.
func (s *Service) SetDefault(ctx context.Context, name string, projects map[string]string, revision string) error {
	c, rev := s.Snapshot()
	if revision != rev || len(c.Integrations) != 1 || name == c.DefaultCredential {
		return errors.New("check the default account and reload before trying again")
	}
	matches, err := s.ProjectMatches(ctx, name, slices.Collect(maps.Keys(projects)))
	if err != nil {
		return err
	}
	for _, in := range c.Integrations {
		for n, i := range in.Installations {
			for k := range i.Repositories {
				r := &i.Repositories[k]
				r.ExecutionCredential = r.Account(i)
				if !r.UseDefault {
					continue
				}
				if !slices.Contains(matches[r.Name], projects[r.Name]) {
					return errors.New("Amp project match changed. Review your selection again")
				}
				r.ExecutionCredential, r.Project = name, projects[r.Name]
			}
			in.Installations[n].ExecutionCredential = ""
		}
		guard := s.workspaceGuard(in.ID, rev)
		guard.newDefault = name
		return s.saveIntegration(ctx, in, nil, guard)
	}
	return errors.New("missing GitHub App")
}

// RemoveServiceKey rechecks assignments and outstanding jobs under the same
// lock as admission. Finished history keeps the name, not the key.
func (s *Service) RemoveServiceKey(ctx context.Context, name, revision string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if revision != s.revision() || s.config.Credentials[name] == "" || name == s.config.DefaultCredential && !(s.scopedOnly && len(s.config.Credentials) == 1) {
		return errors.New("choose a saved account other than the default and reload")
	}
	next := s.config
	next.Version = 4
	next.Integrations = maps.Clone(next.Integrations)
	for id, in := range next.Integrations {
		in.Installations = slices.Clone(in.Installations)
		for n, i := range in.Installations {
			for _, r := range i.Repositories {
				if r.Account(i) == name {
					return errors.New("reassign all repositories, including disabled ones, before removing this account")
				}
			}
			if i.ExecutionCredential == name {
				in.Installations[n].ExecutionCredential = ""
			}
		}
		next.Integrations[id] = in
	}
	if err := s.store.VisitOutstandingReviews(ctx, func(record store.ReviewRecord) error {
		j, err := s.decode(record)
		if err != nil {
			return errors.New("could not verify review history")
		}
		if cmp.Or(j.ExecutionCredential, j.App) != name {
			return nil
		}
		unresolved := j.Status == store.ReviewQueued || j.Status == store.ReviewRunning || j.Status == store.ReviewUnknown
		if unresolved || j.needsThreadCleanup() && j.ExecutionBinding == hash(next.Credentials[name]) {
			return fmt.Errorf("%s#%d still needs this account for review or thread cleanup. Check its status in Reviews before removing the account", j.Repository, j.Number)
		}
		return nil
	}); err != nil {
		return err
	}
	next.Credentials = maps.Clone(next.Credentials)
	delete(next.Credentials, name)
	if len(next.Credentials) == 0 {
		next.DefaultCredential = ""
	}
	return s.saveConfiguration(ctx, next)
}

func (s *Service) Deleted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deleted
}

// DeleteCustomer cannot strand a billable run or erase the deployment registry.
func (s *Service) DeleteCustomer(ctx context.Context, revision string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.scopedOnly || s.deleted || revision != s.revision() || len(s.active) > 0 || len(s.config.Credentials) > 0 {
		return errors.New("finish reviews and remove all connections first")
	}
	for _, app := range s.config.Integrations {
		if len(app.Installations) > 0 {
			return errors.New("disconnect GitHub first")
		}
	}
	if err := s.store.VisitOutstandingReviews(ctx, func(store.ReviewRecord) error { return errors.New("resolve pending reviews and cleanup first") }); err != nil {
		return err
	}
	if err := s.store.DeleteCustomer(ctx); err != nil {
		return err
	}
	s.deleted = true
	s.config = emptyConfiguration()
	s.pending = pendingState{}
	if s.stopWorker != nil {
		s.stopWorker()
	}
	return nil
}
