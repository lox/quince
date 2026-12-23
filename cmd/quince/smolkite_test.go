package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestSmolkiteChildIsolation(t *testing.T) {
	if os.Getenv("BUILDKITE_JOB_ID") == "" {
		return
	}
	// Leave a marker outside the checkout in each disposable guest. Reusing a
	// child's disk for the next job would make the second mkdir fail.
	if err := os.Mkdir("/tmp/quince-smolkite-pr-probe", 0700); err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{"HEAD", "FETCH_HEAD"} {
		head, err := exec.Command("git", "rev-parse", ref).Output()
		if err != nil {
			t.Fatal(err)
		}
		if got, want := strings.TrimSpace(string(head)), os.Getenv("BUILDKITE_COMMIT"); got != want {
			t.Fatalf("%s = %s, Buildkite scheduled %s", ref, got, want)
		}
	}
	count, err := exec.Command("git", "rev-list", "--count", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.TrimSpace(string(count)); n != "1" {
		t.Fatalf("snapshot contains %s commits, want one", n)
	}
}
