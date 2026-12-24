package reviews

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"ampcode.com/lox/quince/internal/store"
	"golang.org/x/sync/errgroup"
)

// Configuration is the sole persisted source of review policy and credentials.
// It belongs to one gateway user, even when an execution key is workspace-owned.
type Configuration struct {
	Version           int
	DefaultCredential string `json:",omitempty"`
	Integrations      map[string]Integration
	Credentials       map[string]string
}

type Settings struct {
	FailOn, Visibility string
	TimeoutMinutes     int
}

// Integration represents one GitHub App, not one installation of that App.
type Integration struct {
	ID                        string
	AppID                     int64
	PrivateKey, WebhookSecret string
	Enabled                   bool
	Settings
	Installations []Installation
}

type Installation struct {
	ID                  int64
	OwnerID             int64
	Owner               string
	ExecutionCredential string
	Repositories        []Repository
}

type Repository struct {
	ID                  int64
	Name, Project       string
	ExecutionCredential string `json:",omitempty"`
	UseDefault          bool   `json:",omitempty"`
	Enabled             bool
	Trunk               bool     `json:",omitempty"`
	SkipPR              bool     `json:",omitempty"`
	LocalUser           string   `json:",omitempty"`
	TrunkRef            string   `json:",omitempty"`
	TrunkStart          string   `json:",omitempty"`
	TrunkEpoch          string   `json:",omitempty"`
	Reporter            Reporter `json:",omitzero"`
	Settings
}

// Account resolves pre-workspace rows until their next configuration save.
func (r Repository) Account(i Installation) string {
	return cmp.Or(r.ExecutionCredential, i.ExecutionCredential)
}

func emptyConfiguration() Configuration {
	return Configuration{Version: 2, Integrations: map[string]Integration{}, Credentials: map[string]string{}}
}

// resolve produces an ephemeral execution binding; it is never stored as config.
func (c Configuration) resolve(id string, installation int64, repo string) (App, bool) {
	in, ok := c.Integrations[id]
	if !ok {
		return App{}, false
	}
	for _, i := range in.Installations {
		if i.ID != installation {
			continue
		}
		for _, r := range i.Repositories {
			if r.Name != strings.ToLower(repo) {
				continue
			}
			settings := in.Settings
			if r.FailOn != "" {
				settings.FailOn = r.FailOn
			}
			if r.Visibility != "" {
				settings.Visibility = r.Visibility
			}
			if r.TimeoutMinutes != 0 {
				settings.TimeoutMinutes = r.TimeoutMinutes
			}
			return App{ID: in.ID, AppID: in.AppID, InstallationID: i.ID, Owner: i.Owner, GitHubOwnerID: i.OwnerID,
				RepositoryID: r.ID, ExecutionCredential: r.Account(i), PrivateKey: in.PrivateKey, WebhookSecret: in.WebhookSecret,
				AmpKey: c.Credentials[r.Account(i)], Projects: map[string]string{r.Name: r.Project},
				Enabled: in.Enabled && r.Enabled && i.OwnerID > 0 && r.ID > 0,
				Trunk:   r.Trunk, SkipPR: r.SkipPR, LocalUser: r.LocalUser, TrunkRef: r.TrunkRef, TrunkStart: r.TrunkStart, TrunkEpoch: r.TrunkEpoch, reporter: r.Reporter,
				FailOn: settings.FailOn, Visibility: settings.Visibility, TimeoutMinutes: settings.TimeoutMinutes}, true
		}
	}
	return App{}, false
}

// A review's access depends on what it does, so there are four rules:
//
//   - authorizes: running, recovering and publishing a queued review need the
//     exact binding it was queued with, so any change to the integration's
//     settings, key or repositories stops it.
//   - admits: new reviews and reruns need the integration enabled for the
//     same repository, and take its current settings.
//   - ownsCheck: owner actions on an ended review's check, closing it or
//     accepting its findings, need only the same repository, so they work
//     while the integration is paused or after its settings change.
//   - Cleanup archives threads with the execution key the review ran under,
//     matched by its ExecutionBinding, so removed repositories are cleaned up.
func (c Configuration) authorizes(j Job) (App, bool) {
	a, ok := c.ownsCheck(j)
	return a, ok && a.Enabled && a.binding() == j.Binding
}

func (c Configuration) admits(j Job) (App, bool) {
	a, ok := c.ownsCheck(j)
	if j.Kind == "" {
		return a, ok && a.Enabled && !a.SkipPR
	}
	return a, ok && j.Kind == "trunk" && a.Enabled && a.Trunk && a.TrunkEpoch == j.TrunkEpoch
}

func (c Configuration) ownsCheck(j Job) (App, bool) {
	a, ok := c.resolve(j.App, j.InstallationID, j.Repository)
	return a, ok && a.RepositoryID == j.RepositoryID
}

func (c Configuration) apps() []App {
	var apps []App
	for id, in := range c.Integrations {
		for _, i := range in.Installations {
			for _, r := range i.Repositories {
				a, _ := c.resolve(id, i.ID, r.Name)
				apps = append(apps, a)
			}
		}
	}
	return apps
}

// Configuration returns a detached, presentation-safe copy. Keys are never read back.
func (s *Service) Configuration() Configuration {
	c, _ := s.Snapshot()
	return c
}

// Snapshot binds confirmation to the configuration the owner actually saw,
// including key rotations that do not change the displayed account names.
func (s *Service) Snapshot() (Configuration, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := emptyConfiguration()
	c.Version = s.config.Version
	c.DefaultCredential = s.config.DefaultCredential
	for id, in := range s.config.Integrations {
		in.PrivateKey, in.WebhookSecret = "", ""
		in.Installations = slices.Clone(in.Installations)
		for n, i := range in.Installations {
			in.Installations[n].Repositories = slices.Clone(i.Repositories)
			for k := range i.Repositories {
				in.Installations[n].Repositories[k].Reporter.TokenHash = ""
			}
		}
		c.Integrations[id] = in
	}
	for id := range s.config.Credentials {
		c.Credentials[id] = ""
	}
	return c, s.revision()
}

// Caller holds mu. A replacement repository must invalidate a pending
// confirmation even when the owner/repo name hasn't changed.
func (s *Service) revision() string {
	ids := make(map[string]int64)
	for _, p := range s.pending.Entries {
		ids[p.Integration+"/"+p.Repository] = p.RepositoryID
	}
	return hash([]any{s.owner, s.config, ids})
}

// InstallationRepositories lists repositories visible to an integration's saved
// installations, sorted by name. Unsaved installations are not listed: their
// owner has not been verified. Listing approves nothing. Return healthy accounts
// even if one installation is suspended or times out.
func (s *Service) InstallationRepositories(ctx context.Context, id string) ([]InstallationRepository, error) {
	s.mu.Lock()
	in, ok := s.config.Integrations[id]
	s.mu.Unlock()
	if !ok {
		return nil, errors.New("unknown review integration")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var group errgroup.Group
	group.SetLimit(4)
	lists := make([][]InstallationRepository, len(in.Installations))
	for n, i := range in.Installations {
		if i.OwnerID <= 0 {
			continue
		}
		group.Go(func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			var err error
			lists[n], err = s.github.installationRepositories(ctx, App{AppID: in.AppID, PrivateKey: in.PrivateKey, InstallationID: i.ID, Owner: i.Owner, GitHubOwnerID: i.OwnerID})
			return err
		})
	}
	err := group.Wait()
	repos := slices.Concat(lists...)
	slices.SortFunc(repos, func(a, b InstallationRepository) int { return strings.Compare(a.Name, b.Name) })
	return slices.CompactFunc(repos, func(a, b InstallationRepository) bool { return a.Name == b.Name }), err
}

// ValidServiceKey checks the format only. The CLI checks project access before launch.
func ValidServiceKey(key string) bool {
	suffix, ok := strings.CutPrefix(key, "sgamp_sa_")
	return ok && suffix != "" && len(key) <= 4096 && !strings.ContainsAny(key, " \t\r\n\x00")
}

func (s *Service) checkKey(ctx context.Context, key string) error {
	if scopedToken(key) && len(key) <= 4096 && !strings.ContainsAny(key, " \t\r\n\x00") {
		_, err := s.scoped.actor(ctx, key)
		return err
	}
	if s.scopedOnly {
		return errors.New("use a scoped Amp service account token (amp_pat_)")
	}
	if !ValidServiceKey(key) {
		return errors.New("use an Amp service account token (amp_pat_) or full-access key (sgamp_sa_)")
	}
	return nil
}

// AddServiceKey makes the first connection the default without enabling reviews.
func (s *Service) AddServiceKey(ctx context.Context, name, key string) error {
	if !namePattern.MatchString(name) || strings.HasPrefix(name, "sgamp_") || strings.HasPrefix(name, "amp_pat_") {
		return errors.New("choose a short name like quince, separate from your key")
	}
	if err := s.checkKey(ctx, key); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.config.Credentials[name]; exists {
		return errors.New("that name is already in use; choose another name or rotate the key in Connections")
	}
	if len(s.config.Credentials) >= 20 {
		return errors.New("at most twenty execution credentials per account")
	}
	next := s.config
	next.Credentials = maps.Clone(next.Credentials)
	next.Credentials[name] = key
	if len(next.Credentials) == 1 {
		next.DefaultCredential = name
	}
	if err := s.saveConfiguration(ctx, next); err != nil {
		return errors.New("could not save the key; try again")
	}
	return nil
}

// ShareApp provisions only the deployment credentials, never another ledger's
// settings, installations or billing assignments. Called before starting work.
func (s *Service) ShareApp(ctx context.Context, primary *Service, scopedOnly bool) error {
	s.scopedOnly = scopedOnly
	if s.deleted {
		return nil
	}
	primary.mu.Lock()
	apps := primary.config.Integrations
	primary.mu.Unlock()
	for _, app := range apps {
		return s.ProvisionApp(ctx, app.AppID, app.PrivateKey, app.WebhookSecret)
	}
	return errors.New("missing shared GitHub App")
}

func (s *Service) ScopedOnly() bool { return s.scopedOnly }

func (c Configuration) installationIDs() []int64 {
	var ids []int64
	for _, app := range c.Integrations {
		for _, i := range app.Installations {
			ids = append(ids, i.ID)
		}
	}
	return ids
}

// ProvisionApp runs before serving. Keep the original route and job bindings
// on upgrades; only the operator can supply a new signing key and secret.
func (s *Service) ProvisionApp(ctx context.Context, appID int64, key, secret string) error {
	s.mu.Lock()
	c := s.config
	s.mu.Unlock()
	in := Integration{ID: "quince", AppID: appID, Enabled: s.scopedOnly, Settings: Settings{FailOn: "high", Visibility: "private", TimeoutMinutes: 30}}
	for id, saved := range c.Integrations {
		if len(c.Integrations) != 1 || saved.AppID != appID || saved.ID != id {
			return errors.New("expected only the deployment GitHub App; check the encrypted configuration")
		}
		if key == "" && secret == "" || key == saved.PrivateKey && secret == saved.WebhookSecret {
			return nil
		}
		in = saved
	}
	if key == "" || secret == "" {
		return errors.New("provision both QUINCE_GITHUB_PRIVATE_KEY and QUINCE_GITHUB_WEBHOOK_SECRET")
	}
	in.PrivateKey, in.WebhookSecret = key, secret
	return s.SaveIntegration(ctx, in, nil)
}

// SaveIntegration verifies GitHub identities before committing configuration.
// Blank credentials retain saved values; credentials are shared by explicit name.
func (s *Service) SaveIntegration(ctx context.Context, in Integration, credentials map[string]string) error {
	return s.saveIntegration(ctx, in, credentials, nil)
}

// ProjectlessAccount reports only the execution mode, never the credential.
func (s *Service) ProjectlessAccount(account string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return scopedToken(s.config.Credentials[account])
}

// ProjectMatches never returns a key to the browser.
func (s *Service) ProjectMatches(ctx context.Context, account string, names []string) (map[string][]string, error) {
	s.mu.Lock()
	key := s.config.Credentials[account]
	s.mu.Unlock()
	if key == "" {
		return nil, errors.New("choose a saved Amp account")
	}
	if scopedToken(key) {
		if _, err := s.scoped.actor(ctx, key); err != nil {
			return nil, err
		}
		matches := map[string][]string{}
		for _, name := range names {
			matches[name] = []string{Projectless}
		}
		return matches, nil
	}
	return s.amp.Projects(ctx, key)
}

// ReplaceServiceKey checks the existing mappings with the replacement before
// revoking the previous key. It must never silently change projects.
func (s *Service) ReplaceServiceKey(ctx context.Context, in Integration, name, key, revision string) error {
	if scopedToken(key) != s.ProjectlessAccount(name) {
		return errors.New("connect a separate account and reassign repositories to change execution mode")
	}
	if err := s.checkKey(ctx, key); err != nil {
		return err
	}
	if scopedToken(key) {
		return s.SaveWorkspace(ctx, in, map[string]string{name: key}, revision)
	}
	matches, err := s.amp.Projects(ctx, key)
	if err != nil {
		return errors.New("could not list Amp projects with the new key")
	}
	for _, i := range in.Installations {
		for _, r := range i.Repositories {
			if r.Enabled && r.Account(i) == name && !slices.Contains(matches[r.Name], r.Project) {
				return fmt.Errorf("new key cannot access the assigned project for %s", r.Name)
			}
		}
	}
	return s.SaveWorkspace(ctx, in, map[string]string{name: key}, revision)
}

// SaveWorkspace also pins the identities of pending repositories in bulk edits.
func (s *Service) SaveWorkspace(ctx context.Context, in Integration, credentials map[string]string, revision string) error {
	return s.saveIntegration(ctx, in, credentials, s.workspaceGuard(in.ID, revision))
}

func (s *Service) workspaceGuard(id, revision string) *saveGuard {
	guard := &saveGuard{base: revision, pending: map[string]int64{}}
	for _, p := range s.Pending(id) {
		guard.pending[p.Repository] = p.RepositoryID
	}
	return guard
}

func validSettings(v Settings, optional bool) bool {
	return (optional && v.FailOn == "" || severityRank(v.FailOn) >= 0) &&
		(optional && v.Visibility == "" || v.Visibility == "private" || v.Visibility == "workspace") &&
		(optional && v.TimeoutMinutes == 0 || v.TimeoutMinutes >= 5 && v.TimeoutMinutes <= 120)
}

// saveGuard binds a save to the configuration it was derived from and,
// when verifying, to the repository ID a pending approval was recorded with.
type saveGuard struct {
	base       string
	pending    map[string]int64
	newDefault string
}

func (s *Service) saveIntegration(ctx context.Context, in Integration, credentials map[string]string, guard *saveGuard) error {
	// Detach caller-owned slices before normalization and retaining the config.
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	// Decode into a fresh value: json reuses a non-nil slice's backing array.
	var detached Integration
	if err := json.Unmarshal(raw, &detached); err != nil {
		return err
	}
	in = detached
	s.mu.Lock()
	previous := s.config // Published configurations are immutable.
	base := s.revision()
	s.mu.Unlock()
	if guard != nil && guard.base != base {
		return errors.New("review configuration changed; reload and try again")
	}
	old, exists := previous.Integrations[in.ID]
	if guard != nil && (!exists || in.PrivateKey != "" || in.WebhookSecret != "") {
		return errors.New("GitHub App credentials are managed by the deployment")
	}
	if exists && old.AppID != in.AppID {
		return errors.New("create a new integration for a different GitHub App")
	}
	if !exists && len(previous.Integrations) >= 10 {
		return errors.New("at most ten review Apps per account")
	}
	for id, other := range previous.Integrations {
		if id != in.ID && other.AppID == in.AppID {
			return errors.New("duplicate GitHub App")
		}
	}
	if !namePattern.MatchString(in.ID) || in.AppID <= 0 {
		return errors.New("invalid App identity")
	}
	if in.PrivateKey == "" {
		in.PrivateKey = old.PrivateKey
	}
	if in.WebhookSecret == "" {
		in.WebhookSecret = old.WebhookSecret
	}
	if _, err := privateKey(in.PrivateKey); err != nil {
		return err
	}
	if len(in.WebhookSecret) < 16 || len(in.WebhookSecret) > 1024 {
		return errors.New("supply a webhook secret (16–1024 bytes)")
	}
	if !validSettings(in.Settings, false) {
		return errors.New("choose a severity, private/workspace visibility, and a 5–120 minute timeout")
	}
	// Older workers must refuse this file rather than charge an installation's
	// fallback account for a repository whose assignment they cannot read.
	next := Configuration{Version: 4, DefaultCredential: previous.DefaultCredential, Integrations: maps.Clone(previous.Integrations), Credentials: maps.Clone(previous.Credentials)}
	if guard != nil && guard.newDefault != "" {
		next.DefaultCredential = guard.newDefault
	}
	for id, key := range credentials {
		if !namePattern.MatchString(id) || len(key) > 4096 {
			return errors.New("invalid execution credential name or key")
		}
		if key != "" {
			next.Credentials[id] = key
		}
		if next.Credentials[id] == "" {
			return errors.New("supply an Amp service account API key for each new execution credential")
		}
	}
	if len(next.Credentials) > 20 {
		return errors.New("at most twenty execution credentials per account")
	}
	if s.scopedOnly {
		if in.Visibility != "private" {
			return errors.New("beta reviews require private visibility")
		}
		for _, key := range next.Credentials {
			if !scopedToken(key) {
				return errors.New("beta reviews require scoped tokens")
			}
		}
	}
	moving, err := in.verifyInstallations(ctx, s.github, s.scopedOnly, previous, next, guard)
	if err != nil {
		return err
	}
	next.Integrations[in.ID] = in
	return s.commitIntegration(ctx, base, next, in.ID, moving)
}

// verifyInstallations fills in the detached candidate, never the published
// configuration. GitHub calls run without the worker lock. Workspace edits
// must also check for outstanding reviews on changed assignments at commit.
func (in *Integration) verifyInstallations(ctx context.Context, github *GitHub, scopedOnly bool, previous, next Configuration, guard *saveGuard) (map[int64]bool, error) {
	if len(in.Installations) > 20 {
		return nil, errors.New("at most twenty approved installations per App")
	}
	old := previous.Integrations[in.ID]
	keyChanged := in.PrivateKey != old.PrivateKey
	seenInstallations, seenRepositories := map[int64]bool{}, map[string]bool{}
	moving := map[int64]bool{}
	for n := range in.Installations {
		i := &in.Installations[n]
		i.Owner = strings.ToLower(strings.TrimSpace(i.Owner))
		if i.ID <= 0 || !namePattern.MatchString(i.Owner) || seenInstallations[i.ID] {
			return nil, errors.New("supply distinct installation IDs and GitHub owners")
		}
		seenInstallations[i.ID] = true
		if i.ExecutionCredential != "" && next.Credentials[i.ExecutionCredential] == "" {
			return nil, errors.New("select a saved execution credential for each installation")
		}
		if len(i.Repositories) > 100 {
			return nil, errors.New("at most one hundred repositories per installation")
		}
		// Never trust an owner ID supplied by the browser. Retain only the stored
		// identity, then verify it with GitHub before approving a new installation.
		var saved Installation
		for _, prior := range old.Installations {
			if prior.ID == i.ID {
				if prior.Owner != i.Owner {
					return nil, errors.New("an approved installation cannot be reassigned to another owner")
				}
				saved = prior
			}
		}
		a := App{AppID: in.AppID, PrivateKey: in.PrivateKey, InstallationID: i.ID, Owner: i.Owner, GitHubOwnerID: cmp.Or(saved.OwnerID, i.OwnerID)}
		if saved.OwnerID == 0 || keyChanged {
			ownerID, err := github.verifyInstallation(ctx, a)
			if err != nil {
				return nil, fmt.Errorf("verify installation %d: %w", i.ID, err)
			}
			a.GitHubOwnerID = ownerID
		}
		i.OwnerID = a.GitHubOwnerID
		for k := range i.Repositories {
			r := &i.Repositories[k]
			r.Name, r.Project = strings.ToLower(strings.TrimSpace(r.Name)), strings.TrimSpace(r.Project)
			if !validRepository(r.Name) || !strings.HasPrefix(r.Name, i.Owner+"/") || seenRepositories[r.Name] || !validSettings(r.Settings, true) {
				return nil, errors.New("configure distinct owner/repo names and valid overrides")
			}
			seenRepositories[r.Name] = true
			if !r.Trunk || !scopedOnly {
				r.LocalUser = ""
			} else if r.LocalUser != "" && !localUserPattern.MatchString(r.LocalUser) {
				return nil, errors.New("enter a valid Amp user ID for local reviews")
			}
			if r.SkipPR && !r.Trunk {
				return nil, errors.New("choose pull requests, main or both")
			}
			r.TrunkRef, r.TrunkStart, r.TrunkEpoch = "", "", ""
			r.Reporter = Reporter{}
			r.ID = 0
			r.ExecutionCredential = r.Account(*i)
			if r.UseDefault && r.ExecutionCredential != next.DefaultCredential {
				r.UseDefault = false
			}
			key := next.Credentials[r.ExecutionCredential]
			if key == "" {
				return nil, fmt.Errorf("choose a saved Amp account for %s", r.Name)
			}
			unchanged := false
			for _, repository := range saved.Repositories {
				if repository.Name == r.Name {
					r.ID = repository.ID
					if repository.Trunk && repository.Enabled && r.Trunk && r.Enabled {
						r.TrunkRef, r.TrunkStart = repository.TrunkRef, repository.TrunkStart
						r.TrunkEpoch = repository.TrunkEpoch
						r.Reporter = repository.Reporter
					}
					unchanged = repository.Project == r.Project && repository.Account(saved) == r.ExecutionCredential && previous.Credentials[r.ExecutionCredential] == key
					if guard != nil && !unchanged {
						moving[r.ID] = true
					}
				}
			}
			if scopedToken(key) {
				if r.Project != Projectless && (r.Enabled || !unchanged) {
					return nil, fmt.Errorf("%s requires a projectless assignment or a full-access key for a mapped project", r.Name)
				}
				if r.Project == Projectless && cmp.Or(r.Visibility, in.Visibility) != "private" {
					return nil, fmt.Errorf("choose private visibility for projectless reviews on %s", r.Name)
				}
			} else if !validRepository(r.Project) {
				return nil, errors.New("configure an exact Amp namespace/project mapping")
			}
			if r.ID == 0 || keyChanged {
				id, err := github.verifyRepository(ctx, a, *r)
				if err != nil {
					return nil, err
				}
				r.ID = id
			}
			if r.Trunk && r.Enabled && r.TrunkStart == "" {
				a.Projects = map[string]string{r.Name: r.Project}
				gh, err := github.session(ctx, a, r.Name)
				if err != nil {
					return nil, err
				}
				r.TrunkRef, r.TrunkStart, err = gh.protectedTip(ctx, r.ID)
				r.TrunkEpoch = rand.Text()
				if err != nil {
					return nil, fmt.Errorf("enable trunk reviews for %s: %w", r.Name, err)
				}
			}
			if guard != nil && guard.pending[r.Name] != 0 && r.ID != guard.pending[r.Name] {
				return nil, errors.New("this repository was recreated after it sent the pull request; ignore it, or add it from the repository list")
			}
		}
	}
	return moving, nil
}

// commitIntegration rejects edits that went stale during GitHub verification
// and orders the save and any revocations against new worker claims.
func (s *Service) commitIntegration(ctx context.Context, base string, next Configuration, id string, moving map[int64]bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revision() != base {
		return errors.New("review configuration changed during verification; reload and save again")
	}
	// A detached review needs its original binding for recovery. Check after
	// verification while admission and worker claims are fenced by s.mu.
	if len(moving) > 0 {
		if err := s.store.VisitOutstandingReviews(ctx, func(record store.ReviewRecord) error {
			if record.Scope != id {
				return nil
			}
			j, err := s.decode(record)
			if err != nil {
				return err
			}
			// A recovered job may already have an open GitHub check to close.
			started := j.Status == store.ReviewRunning || j.Status == store.ReviewUnknown || j.Status == store.ReviewQueued && j.CheckID != 0
			if moving[j.RepositoryID] && started {
				return fmt.Errorf("wait for or resolve the %s review on %s#%d before switching accounts", j.Status, j.Repository, j.Number)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	// Evaluate revocation before the commit; disconnecting the browser after a
	// successful save must not prevent cancellation. Shared key edits affect all Apps.
	var revoked []context.CancelFunc
	for id, r := range s.active {
		j, err := s.Review(ctx, id)
		if err != nil {
			return err
		}
		// A finishing review has no cancel: the stop can no longer apply.
		if _, ok := next.authorizes(j); r.cancel != nil && !ok {
			revoked = append(revoked, r.cancel)
		}
	}
	if err := s.saveConfiguration(ctx, next); err != nil {
		return err
	}
	for _, cancel := range revoked {
		cancel()
	}
	return nil
}

// Caller holds s.mu.
func (s *Service) saveConfiguration(ctx context.Context, next Configuration) error {
	if s.deleted {
		return errors.New("customer deleted")
	}
	if next.DefaultCredential != "" {
		next.Version = 4
	}
	b, err := json.Marshal(next)
	if err != nil {
		return err
	}
	// Unlike queued jobs, waiting requests won't be claimed again to notice
	// a revoked binding. Retire them so a new request can use the same head.
	var cancelled []store.ReviewRecord
	if err := s.store.VisitUnapprovedReviews(ctx, func(r store.ReviewRecord) error {
		j, err := s.decode(r)
		if err != nil {
			return err
		}
		if _, ok := next.authorizes(j); !ok {
			j.Status, j.Completed, j.Error = store.ReviewCancelled, time.Now().Unix(), "Review configuration changed. Re-run to request approval under the current assignment."
			cancelled = append(cancelled, j.record())
		}
		return nil
	}); err != nil {
		return err
	}
	if err := s.store.SaveReviewConfiguration(ctx, b, cancelled, next.installationIDs()); err != nil {
		return err
	}
	s.config = next
	if s.startWorker != nil && len(next.Credentials) > 0 {
		s.startWorker()
		s.startWorker = nil
	}
	return nil
}

// Legacy configuration is retained as paused drafts. Identity verification is
// required before re-enabling; history and cleanup credentials keep their IDs.
func readConfiguration(raw []byte) (Configuration, error) {
	c := emptyConfiguration()
	if len(raw) == 0 {
		return c, nil
	}
	var marker struct{ Version int }
	if err := json.Unmarshal(raw, &marker); err != nil {
		return c, err
	}
	if marker.Version != 0 {
		if marker.Version < 2 || marker.Version > 4 {
			return c, errors.New("unsupported review configuration version")
		}
		if err := json.Unmarshal(raw, &c); err != nil {
			return c, err
		}
		if c.Integrations == nil || c.Credentials == nil {
			return c, errors.New("invalid review configuration")
		}
		if marker.Version < 4 {
			c.inferDefault()
		}
		// Pilot UUIDs and scoped tokens cannot run on the CLI. Require explicit
		// approval after remapping, without pausing unrelated installations.
		for _, in := range c.Integrations {
			for _, i := range in.Installations {
				for n, r := range i.Repositories {
					if scopedToken(c.Credentials[r.Account(i)]) && r.Project != Projectless {
						i.Repositories[n].Enabled = false
					}
				}
			}
		}
		return c, nil
	}
	var legacy map[string]struct {
		App
		Repositories  []string
		OwnerApproved bool
	}
	if err := json.Unmarshal(raw, &legacy); err != nil {
		return c, err
	}
	c = emptyConfiguration()
	for id, old := range legacy {
		if old.ID != id || old.AppID <= 0 {
			return c, errors.New("invalid legacy reviews configuration")
		}
		c.Credentials[id] = old.AmpKey
		i := Installation{ID: old.InstallationID, Owner: old.Owner, ExecutionCredential: id}
		for repo, project := range old.Projects {
			if old.OwnerApproved || slices.Contains(old.Repositories, repo) {
				i.Repositories = append(i.Repositories, Repository{Name: repo, Project: project, Enabled: true})
			}
		}
		slices.SortFunc(i.Repositories, func(a, b Repository) int { return strings.Compare(a.Name, b.Name) })
		c.Integrations[id] = Integration{ID: id, AppID: old.AppID, PrivateKey: old.PrivateKey, WebhookSecret: old.WebhookSecret,
			Settings: Settings{FailOn: old.FailOn, Visibility: old.Visibility, TimeoutMinutes: old.TimeoutMinutes}, Installations: []Installation{i}}
	}
	c.inferDefault()
	return c, nil
}

// Older configurations copied the installation account onto every saved row.
// Only infer an unambiguous original payer. Never pick by map order.
func (c *Configuration) inferDefault() {
	installed, used := map[string]bool{}, map[string]bool{}
	for _, in := range c.Integrations {
		for _, i := range in.Installations {
			if i.ExecutionCredential != "" {
				installed[i.ExecutionCredential] = true
			}
			for _, r := range i.Repositories {
				used[r.Account(i)] = true
			}
		}
	}
	if len(installed) == 0 {
		installed = used
	}
	if len(installed) == 0 && len(c.Credentials) == 1 {
		for name := range c.Credentials {
			installed[name] = true
		}
	}
	if len(installed) != 1 {
		return
	}
	for name := range installed {
		if !ValidServiceKey(c.Credentials[name]) {
			return
		}
		c.DefaultCredential = name
	}
	for _, in := range c.Integrations {
		for _, i := range in.Installations {
			for n, r := range i.Repositories {
				i.Repositories[n].UseDefault = r.Account(i) == c.DefaultCredential
			}
		}
	}
}
