package main

import (
	"os"
	"testing"
)

func TestSmolkiteChildIsolation(t *testing.T) {
	// Leave a marker outside the checkout in each disposable guest. Reusing a
	// child's disk for the next job would make the second mkdir fail.
	if os.Getenv("BUILDKITE_JOB_ID") != "" {
		if err := os.Mkdir("/tmp/quince-smolkite-pr-probe", 0700); err != nil {
			t.Fatal(err)
		}
	}
}
