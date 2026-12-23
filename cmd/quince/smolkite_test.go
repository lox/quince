package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestSmolkiteChildIsolation(t *testing.T) {
	// Leave a marker outside the checkout in each disposable guest. Reusing a
	// child's disk for the next job would make the second mkdir fail.
	if os.Getenv("BUILDKITE_JOB_ID") != "" {
		if err := os.Mkdir("/tmp/quince-smolkite-pr-probe", 0700); err != nil {
			t.Fatal(err)
		}
		head, err := exec.Command("git", "rev-parse", "HEAD").Output()
		if err != nil {
			t.Fatal(err)
		}
		if got, want := strings.TrimSpace(string(head)), os.Getenv("BUILDKITE_COMMIT"); got != want {
			t.Fatalf("HEAD = %s, Buildkite scheduled %s", got, want)
		}
	}
}
