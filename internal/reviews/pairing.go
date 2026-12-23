package reviews

import (
	"context"
	"crypto/rand"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"
)

type localPairing struct {
	caller           LocalCaller
	repository, code string
	expires          time.Time
}

// RequestPairing reveals nothing about the owner's repositories. Only the
// signed-in owner can match a code to a configured repository.
func (s *Service) RequestPairing(caller LocalCaller, repository string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	repository = strings.ToLower(repository)
	if !s.scopedOnly || s.deleted || caller.InstallationID <= 0 || !localUserPattern.MatchString(caller.UserID) || !ValidThreadID(caller.ThreadID) || len(repository) > 256 || !validRepository(repository) {
		return "", errors.New("expected a private Amp thread and owner/repository")
	}
	now := time.Now()
	s.pairings = slices.DeleteFunc(s.pairings, func(p localPairing) bool {
		return p.caller.UserID == caller.UserID || !now.Before(p.expires)
	})
	if len(s.pairings) == 64 {
		return "", errors.New("too many pending pairings. Try again in ten minutes")
	}
	code := rand.Text()[:12]
	s.pairings = append(s.pairings, localPairing{caller, repository, code, now.Add(10 * time.Minute)})
	return code, nil
}

// PairingThread previews an authenticated request without granting access.
func (s *Service) PairingThread(installation int64, repository, code string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	caller, err := s.pairing(installation, repository, code)
	return caller.ThreadID, err
}

func (s *Service) pairing(installation int64, repository, code string) (LocalCaller, error) {
	for _, p := range s.pairings {
		if p.caller.InstallationID == installation && p.repository == repository && p.code == code && time.Now().Before(p.expires) {
			return p.caller, nil
		}
	}
	return LocalCaller{}, errors.New("code invalid or expired for this repository. Ask Amp for a new code")
}

// SetLocalReviewer changes only the grant, even if GitHub or Amp is down.
// Empty code and thread disconnect the current reviewer.
func (s *Service) SetLocalReviewer(ctx context.Context, revision, repository, code, thread string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	invalid := errors.New("check the repository and pairing request, then try again")
	if !s.scopedOnly || revision != s.revision() || len(s.config.Integrations) != 1 {
		return invalid
	}
	for id, in := range s.config.Integrations {
		for n, i := range in.Installations {
			k := slices.IndexFunc(i.Repositories, func(r Repository) bool { return r.Name == repository && r.Trunk })
			if k < 0 {
				continue
			}
			r := i.Repositories[k]
			if code == "" && thread == "" {
				if r.LocalUser == "" {
					return invalid
				}
				r.LocalUser = ""
			} else {
				caller, err := s.pairing(i.ID, repository, code)
				if err != nil {
					return err
				}
				if caller.ThreadID != thread || !r.Enabled || r.LocalUser != "" {
					return invalid
				}
				r.LocalUser = caller.UserID
			}
			next := s.config
			next.Integrations = maps.Clone(next.Integrations)
			in.Installations = slices.Clone(in.Installations)
			i.Repositories = slices.Clone(i.Repositories)
			i.Repositories[k] = r
			in.Installations[n] = i
			next.Integrations[id] = in
			return s.saveAndRevoke(ctx, next)
		}
	}
	return invalid
}
