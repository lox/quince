package reviews

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ampcode.com/lox/quince/internal/store"
	"golang.org/x/sync/semaphore"
)

func TestExpiredPublicationIsDefinitelyUnsent(t *testing.T) {
	t.Parallel()
	f, gh := newGitHub(t)
	session, err := gh.session(t.Context(), fixtureApp(t, "lox"), "lox/repo")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	err = session.finish(ctx, Job{CheckID: 101}, "success", "Done")
	if !errors.Is(err, errPatchExpired) || f.concludes != 0 {
		t.Fatalf("expired publication: %v, %d conclusions", err, f.concludes)
	}
	// Expiry during connection acquisition is still before dispatch.
	dialing, stop := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer stop()
	started := make(chan struct{}, 1)
	gh.Client = &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		started <- struct{}{}
		<-dialing.Done()
		return nil, dialing.Err()
	}}}
	err = session.finish(dialing, Job{CheckID: 101}, "success", "Done")
	if !errors.Is(err, errPatchExpired) || len(started) != 1 || f.concludes != 0 {
		t.Fatalf("expiry during dial: %v, %d conclusions", err, f.concludes)
	}
	// A server that saw the PATCH but lost its reply must never be retried.
	dispatched, finish := context.WithTimeout(t.Context(), time.Second)
	defer finish()
	received := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(received)
		<-release
	}))
	defer server.Close()
	defer close(release)
	gh.Client, gh.BaseURL = server.Client(), server.URL
	err = session.finish(dispatched, Job{CheckID: 101}, "success", "Done")
	select {
	case <-received:
		if err == nil || errors.Is(err, errPatchExpired) {
			t.Fatalf("dispatched publication should remain ambiguous: %v", err)
		}
	default:
		t.Fatal("server never received publication")
	}
}

func TestPublicationAvoidsHTTP2Replay(t *testing.T) {
	t.Parallel()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PATCH" && r.ProtoMajor != 1 {
			t.Errorf("PATCH used %s, which can replay after a stream reset", r.Proto)
		}
		if r.Method == "GET" && r.ProtoMajor != 2 {
			t.Errorf("GET lost HTTP/2: %s", r.Proto)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	gh := GitHub{Client: server.Client(), BaseURL: server.URL}
	for _, method := range []string{"GET", "PATCH", "GET"} {
		if err := gh.request(t.Context(), "token", method, "/", struct{}{}, nil); err != nil {
			t.Fatal(err)
		}
	}
}

type staleConn struct{ net.Conn }

func (c staleConn) Write(p []byte) (int, error) {
	if strings.HasPrefix(string(p), "PATCH ") {
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}

func TestPublicationExpiresDuringRedial(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Error("unexpected publication")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	var dials atomic.Int32
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	client := server.Client()
	client.Transport = &http.Transport{DialContext: func(dial context.Context, network, addr string) (net.Conn, error) {
		if dials.Add(1) == 1 {
			conn, err := new(net.Dialer).DialContext(dial, network, addr)
			return staleConn{conn}, err
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	gh := GitHub{Client: client, BaseURL: server.URL}
	if err := gh.request(ctx, "token", "GET", "/", nil, nil); err != nil {
		t.Fatal(err)
	}
	err := gh.request(ctx, "token", "PATCH", "/", struct{}{}, nil)
	if !errors.Is(err, errPatchExpired) || dials.Load() != 2 {
		t.Fatalf("expiry during redial: %v, %d dials", err, dials.Load())
	}
}

func TestTwoDeploysDuringReview(t *testing.T) {
	t.Parallel()
	for _, outcome := range []string{"complete", "cancel", "stuck", "timeout", "unreachable", "late"} {
		t.Run(outcome, func(t *testing.T) { twoDeploys(t, outcome) })
	}
}

func twoDeploys(t *testing.T, outcome string) {
	ctx := t.Context()
	f, gh := newGitHub(t)
	worker, stop := context.WithCancel(ctx)
	amp := &fakeAmp{execute: func(ctx context.Context, _ string, _ Job, record func(string) error) (string, error) {
		if err := record(testThread); err != nil {
			return "", err
		}
		stop()
		return "", errors.Join(errAmbiguous, ctx.Err())
	}}
	s, db, path, key := fixtureService(t, "owner", amp, gh, semaphore.NewWeighted(3))
	a, b := fixtureApp(t, "lox"), fixtureApp(t, "sporevm")
	for _, app := range []App{a, b} {
		if err := s.Save(ctx, app); err != nil {
			t.Fatal(err)
		}
	}
	p := fixturePull("lox/repo", 44)
	deliver(t, s, a, p, "first", "pull_request", "opened", nil)
	if err := s.Step(worker); err != nil {
		t.Fatal(err)
	}
	first := history(t, s)[0]
	var slots *semaphore.Weighted
	for restart := range 2 {
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		var err error
		db, err = store.Open(path, key)
		if err != nil {
			t.Fatal(err)
		}
		slots = semaphore.NewWeighted(3)
		s, err = New(ctx, "owner", db, amp, gh, slots)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Maintain(ctx); err != nil {
			t.Fatal(err)
		}
		j, err := s.Review(ctx, first.ID)
		if err != nil || j.Status != store.ReviewRunning || j.CheckID != first.CheckID || len(j.Threads) != 1 || j.Threads[0].ID != testThread || j.Attempted != first.Attempted || j.Attempts != 1 {
			t.Fatalf("restart %d: status=%s check=%d threads=%v attempts=%d err=%v", restart, j.Status, j.CheckID, j.Threads, j.Attempts, err)
		}
		if slots.TryAcquire(3) || !slots.TryAcquire(2) {
			t.Fatal("disconnected thread must reserve exactly one shared slot")
		}
		slots.Release(2)
		if restart == 0 {
			// The same PR must wait; an unrelated PR can take the spare slot.
			p.Head.SHA = strings.Repeat("c", 40)
			deliver(t, s, a, p, "new-head", "pull_request", "synchronize", nil)
			deliver(t, s, b, fixturePull("sporevm/repo", 55), "other", "pull_request", "opened", nil)
			answer := fullAnswer(t, false)
			amp.execute = func(_ context.Context, _ string, _ Job, record func(string) error) (string, error) {
				return answer, record("T-00000000-0000-0000-0000-000000000456")
			}
			if err := s.Step(ctx); err != nil {
				t.Fatal(err)
			}
			jobs := history(t, s)
			if len(jobs) != 3 || jobs[0].Status != store.ReviewSucceeded || jobs[1].Status != store.ReviewQueued {
				t.Fatal("unrelated PR blocked or same PR launched")
			}
		}
	}
	defer db.Close()
	if outcome == "unreachable" {
		f.onToken = func() bool { return true }
		if err := s.Cancel(ctx, first.ID, false); err != nil {
			t.Fatal(err)
		}
		if err := s.Maintain(ctx); err != nil {
			t.Fatal(err)
		}
		j, err := s.Blocker(ctx)
		if err != nil || j == nil || j.ID != first.ID || !j.Stopped || !slots.TryAcquire(3) {
			t.Fatalf("unconfirmed stop must block the account and release capacity: %v", err)
		}
		return
	}
	if outcome == "complete" {
		j, err := s.Review(ctx, first.ID)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Unix(0, first.Attempted).Add(2 * time.Minute)
		if len(j.Pauses) == 0 || j.Timing(now).Running != 2*time.Minute {
			t.Fatal("a resumed attempt must keep accumulating run time")
		}
	}
	want := store.ReviewSucceeded
	switch outcome {
	case "cancel", "stuck":
		if err := s.Cancel(ctx, first.ID, false); err != nil {
			t.Fatal(err)
		}
		if err := s.Maintain(ctx); err != nil {
			t.Fatal(err)
		}
		j, err := s.Review(ctx, first.ID)
		if err != nil || j.Status != store.ReviewRunning || !j.Stopped || !j.Threads[0].Archived || slots.TryAcquire(3) {
			t.Fatal("an acknowledged archive must retain its slot without blocking the account")
		}
		if outcome == "stuck" {
			if err := s.Maintain(ctx); err != nil {
				t.Fatal(err)
			}
			blocker, err := s.Blocker(ctx)
			if err != nil || blocker == nil || blocker.ID != first.ID || !slots.TryAcquire(3) {
				t.Fatal("a thread still running on the confirmation pass must release capacity for manual reconciliation")
			}
			return
		}
		want = store.ReviewCancelled
	case "timeout", "late":
		j, err := s.Review(ctx, first.ID)
		if err != nil {
			t.Fatal(err)
		}
		j.Started = time.Now().Add(-time.Hour).UnixNano()
		if outcome == "late" {
			deadline := time.Now().Add(time.Second)
			j.Started = deadline.Add(-time.Duration(j.TimeoutMinutes) * time.Minute).UnixNano()
			s.amp = delayedAnswer{amp, deadline}
		}
		j.Attempted = j.Started
		if err := s.update(ctx, &j); err != nil {
			t.Fatal(err)
		}
		want = store.ReviewCancelled
	}
	amp.stopped, amp.answer = true, fullAnswer(t, false)
	for range 2 {
		if err := s.Maintain(ctx); err != nil {
			t.Fatal(err)
		}
	}
	j, err := s.Review(ctx, first.ID)
	if err != nil || j.Status != want || j.CheckID != first.CheckID || f.created != 2 || f.concludes != 2 || len(amp.modes) != 2 || !slots.TryAcquire(3) {
		t.Fatalf("status=%s checks=%d conclusions=%d launches=%d err=%v", j.Status, f.created, f.concludes, len(amp.modes), err)
	}
}

type delayedAnswer struct {
	*fakeAmp
	deadline time.Time
}

func (a delayedAnswer) Answer(ctx context.Context, key string, thread *Thread) (string, error) {
	time.Sleep(time.Until(a.deadline) + time.Millisecond)
	return a.fakeAmp.Answer(ctx, key, thread)
}
