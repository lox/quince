// Package release verifies signed review chains against a Git checkout.
package release

import (
	"bytes"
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
const productionPath = "/api/v1/production"

// Register enables scoped CI access to one explicitly configured repository
// of the primary account. Never select the account or repository from a request.
func Register(mux *http.ServeMux, s *reviews.Service, repository, tokenHash string) error {
	deployHash, actor := os.Getenv("QUINCE_DEPLOY_TOKEN_SHA256"), os.Getenv("QUINCE_DEPLOYER_ID")
	if repository == "" && tokenHash == "" && deployHash == "" && actor == "" {
		return nil
	}
	id, err := strconv.ParseInt(repository, 10, 64)
	want, decodeErr := hex.DecodeString(tokenHash)
	if err != nil || id <= 0 || decodeErr != nil || len(want) != sha256.Size {
		return errors.New("release evidence requires a positive repository ID and SHA-256 token hash")
	}
	if deployHash != "" || actor != "" {
		var deployer int64
		if actor != "" {
			deployer, err = strconv.ParseInt(actor, 10, 64)
			if err != nil || deployer <= 0 || deployHash != "" {
				return errors.New("choose one production reporter: a positive GitHub deployer ID or a deploy token hash")
			}
		} else {
			write, err := hex.DecodeString(deployHash)
			if err != nil || len(write) != sha256.Size || bytes.Equal(write, want) {
				return errors.New("use a distinct SHA-256 deployment token hash")
			}
			mux.HandleFunc("POST "+productionPath, authorized(write, func(w http.ResponseWriter, r *http.Request) {
				var d reviews.Deployment
				if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&d) != nil || d.RepositoryID != id {
					http.Error(w, "invalid deployment or wrong repository", 400)
					return
				}
				if err := s.ReportDeployment(r.Context(), d); err != nil {
					http.Error(w, err.Error(), 409)
					return
				}
				json.NewEncoder(w).Encode(d)
			}))
		}
		s.TrackProduction(id, deployer)
		mux.HandleFunc("GET "+productionPath, authorized(want, func(w http.ResponseWriter, r *http.Request) {
			d, err := s.Production(r.Context())
			if err != nil || d.SHA == "" {
				http.Error(w, "production commit unavailable", 409)
				return
			}
			json.NewEncoder(w).Encode(d)
		}))
	}
	mux.HandleFunc("GET "+path, authorized(want, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		chain, err := s.ReleaseEvidence(r.Context(), id, q.Get("from"), q.Get("to"), q.Get("production") == "true")
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		json.NewEncoder(w).Encode(chain)
	}))
	return nil
}

func authorized(want []byte, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		got := sha256.Sum256([]byte(token))
		if !ok || len(token) < 32 || subtle.ConstantTimeCompare(got[:], want) != 1 {
			http.Error(w, "unauthorized", 401)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		w.Header().Set("Content-Type", "application/json")
		next(w, r.WithContext(ctx))
	}
}

func fetch(client *http.Client, from, to string, production bool) ([]reviews.PushEvidence, error) {
	var chain []reviews.PushEvidence
	err := request(client, path, url.Values{"from": {from}, "to": {to}, "production": {strconv.FormatBool(production)}}, nil, &chain)
	return chain, err
}

func request(client *http.Client, endpoint string, q url.Values, report *reviews.Deployment, result any) error {
	origin := os.Getenv("QUINCE_URL")
	if origin == "" {
		origin = "https://quince.sh"
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("QUINCE_URL must be an HTTPS origin")
	}
	method, credential := "GET", "QUINCE_RELEASE_TOKEN"
	var body bytes.Buffer
	if report != nil {
		method, credential = "POST", "QUINCE_DEPLOY_TOKEN"
		if err := json.NewEncoder(&body).Encode(report); err != nil {
			return err
		}
	}
	token := os.Getenv(credential)
	if len(token) < 32 {
		return fmt.Errorf("set %s", credential)
	}
	u.Path = endpoint
	q.Set("nonce", rand.Text())
	u.RawQuery = q.Encode()
	req, err := http.NewRequest(method, u.String(), &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusConflict {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return fmt.Errorf("%q", strings.TrimSpace(string(b)))
		}
		return fmt.Errorf("%s: HTTP %d", endpoint, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, result); err != nil {
		return fmt.Errorf("invalid response from %s: %w", endpoint, err)
	}
	return nil
}
