// Package release verifies signed review chains against a Git checkout.
package release

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"ampcode.com/lox/quince/internal/reviews"
)

const path = "/api/v1/release-evidence"

// Register enables read-only CI access to one explicitly configured repository
// of the primary account. Never select the account or repository from a request.
func Register(mux *http.ServeMux, s *reviews.Service, repository, tokenHash string) error {
	if repository == "" && tokenHash == "" {
		return nil
	}
	id, err := strconv.ParseInt(repository, 10, 64)
	want, decodeErr := hex.DecodeString(tokenHash)
	if err != nil || id <= 0 || decodeErr != nil || len(want) != sha256.Size {
		return errors.New("release evidence requires a positive repository ID and SHA-256 token hash")
	}
	mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		got := sha256.Sum256([]byte(token))
		if !ok || len(token) < 32 || subtle.ConstantTimeCompare(got[:], want) != 1 {
			http.Error(w, "unauthorized", 401)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		q := r.URL.Query()
		chain, err := s.ReleaseEvidence(ctx, id, q.Get("from"), q.Get("to"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(chain)
	})
	return nil
}

func fetch(client *http.Client, from, to string) ([]reviews.PushEvidence, error) {
	origin := os.Getenv("QUINCE_URL")
	if origin == "" {
		origin = "https://quince.sh"
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("QUINCE_URL must be an HTTPS origin")
	}
	token := os.Getenv("QUINCE_RELEASE_TOKEN")
	if len(token) < 32 {
		return nil, errors.New("set QUINCE_RELEASE_TOKEN for live verification")
	}
	u.Path = path
	u.RawQuery = url.Values{"from": {from}, "to": {to}, "nonce": {rand.Text()}}.Encode()
	req, err := http.NewRequest(http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusConflict {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return nil, fmt.Errorf("coverage unavailable: %q", strings.TrimSpace(string(b)))
		}
		return nil, fmt.Errorf("release evidence: HTTP %d", resp.StatusCode)
	}
	var chain []reviews.PushEvidence
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &chain); err != nil {
		return nil, fmt.Errorf("invalid release evidence: %w", err)
	}
	return chain, nil
}
