package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ampcode.com/lox/quince/internal/reviews"
)

func TestReviewContinuation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		calls int
		ok    bool
	}{
		{"valid", 1, true},
		{"member fork", 1, true},
		{"unknown contributor values", 1, true},
		{"repair", 2, true},
		{"invalid twice", 2, false},
		{"wrong continuation", 2, false},
		{"truncated", 1, false},
		{"malformed stream", 1, false},
		{"wrong result", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
			t.Setenv("SCENARIO", tc.name)
			t.Setenv("CALLS", filepath.Join(dir, "calls"))
			t.Setenv("AMP_API_KEY", "fixture")
			t.Setenv("HTTPS_PROXY", "http://proxy.invalid:8080")
			script := `#!/bin/sh
set -eu
id=T-00000000-0000-0000-0000-000000000123
other=T-00000000-0000-0000-0000-000000000456
case "$*" in
  'threads export '*) echo '{"meta":{"threadAgent":{"pluginAgentModeKey":"quince"}}}'; exit;;
  'threads archive '*)
    while [ "$1" != --settings-file ]; do shift; done
    grep -Fq '"amp.proxy":"http://proxy.invalid:8080"' "$2"
    touch "$CALLS.archived"; exit;;
esac
echo "$*" >> "$CALLS"
prompt=$(cat)
printf '%s' "$prompt" > "$CALLS.prompt"
answer='{"summary":"ok","findings":[]}'
case "$*" in
  "threads continue $id "*)
    case "$prompt" in *'Do not review again.'*) ;; *) exit 1;; esac
    if [ "$SCENARIO" = 'wrong continuation' ]; then id=$other; fi
    if [ "$SCENARIO" = 'invalid twice' ]; then answer=bad; fi;;
  *) case "$SCENARIO" in repair|'invalid twice'|'wrong continuation') answer=bad;; esac;;
esac
printf '{"type":"system","subtype":"init","session_id":"%s"}\n' "$id"
if [ "$SCENARIO" = truncated ]; then exit 0; fi
if [ "$SCENARIO" = 'malformed stream' ]; then echo broken; fi
if [ "$SCENARIO" = 'wrong result' ]; then id=$other; fi
printf '{"type":"result","session_id":"%s","result":"%s"}\n' "$id" "$(printf %s "$answer" | sed 's/"/\\"/g')"
echo '{"type":"result","is_error":true,"error":"User cancelled"}'
`
			if err := os.WriteFile(filepath.Join(dir, "amp"), []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("RB_REPO", dir)
			t.Setenv("RB_NWO", "org/repo")
			t.Setenv("RB_PR_NUMBER", "1")
			t.Setenv("RB_BASE", "base")
			t.Setenv("RB_HEAD", "head")
			t.Setenv("RB_OUT", filepath.Join(dir, "out"))
			t.Setenv("RB_DIFF", filepath.Join(dir, "diff"))
			t.Setenv("RB_PR_JSON", filepath.Join(dir, "pr.json"))
			pr := `{"title":"Update docs"}`
			want := `GitHub author association: "unknown"; PR source: unknown.`
			switch tc.name {
			case "member fork":
				pr = `{"title":"Update docs","contributor":{"association":"MEMBER","source":"fork","external":true}}`
				want = `GitHub author association: "MEMBER"; PR source: fork.`
			case "unknown contributor values":
				pr = `{"contributor":{"association":"UNLISTED","source":"other"}}`
			}
			if err := os.WriteFile(os.Getenv("RB_PR_JSON"), []byte(pr), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(os.Getenv("RB_DIFF"), nil, 0600); err != nil {
				t.Fatal(err)
			}
			err := run()
			if tc.ok && tc.calls == 1 {
				prompt, readErr := os.ReadFile(os.Getenv("CALLS") + ".prompt")
				if readErr != nil {
					t.Fatal(readErr)
				}
				if tc.name == "valid" {
					if strings.Contains(string(prompt), "GitHub author association") {
						t.Fatal("standard benchmark exposed contributor context")
					}
				} else if !strings.Contains(string(prompt), want) {
					t.Fatalf("missing %s", want)
				}
			}
			if _, err := os.Stat(os.Getenv("CALLS") + ".archived"); err != nil {
				t.Fatal("thread was not archived using the benchmark proxy")
			}
			calls, _ := os.ReadFile(os.Getenv("CALLS"))
			_, stat := os.Stat(os.Getenv("RB_OUT"))
			if (err == nil) != tc.ok || (stat == nil) != tc.ok || strings.Count(string(calls), "\n") != tc.calls {
				t.Fatalf("run: %v, output: %v, calls: %s", err, stat, calls)
			}
		})
	}
}

func TestSecondReviewer(t *testing.T) {
	full := []string{"a.go:2"}
	for range 19 {
		full = append(full, "a.go:1")
	}
	for _, tc := range []struct {
		name, mode, scenario string
		calls                int
		files                []string
	}{
		{"single late critical", "quince", "full", 1, full},
		{"paired late critical after overlaps", "quince-pair", "full", 2, append([]string{"a.go:2", "a.go:3"}, full[1:19]...)},
		{"paired late critical on fallback", "quince-pair", "full fails", 2, full},
		{"single never escalates", "quince", "", 1, []string{"a.go:1", "a.go:2"}},
		{"paired adds non-overlapping findings", "quince-pair", "", 2, []string{"a.go:1", "a.go:2", "a.go:3"}},
		{"paired keeps the first review when the second fails", "quince-pair", "second fails", 2, []string{"a.go:1", "a.go:2"}},
		{"paired keeps the first review when the second stalls", "quince-pair", "second stalls", 2, []string{"a.go:1", "a.go:2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limit := reviews.EscalationLimit
			reviews.EscalationLimit = time.Second
			t.Cleanup(func() { reviews.EscalationLimit = limit })
			dir := t.TempDir()
			t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
			t.Setenv("SCENARIO", tc.scenario)
			t.Setenv("OVERLAPS", strings.Repeat(`{"severity":"high","title":"t","message":"m","suggestion":"s","path":"a.go","startLine":1},`, 21))
			t.Setenv("CALLS", filepath.Join(dir, "calls"))
			t.Setenv("AMP_API_KEY", "fixture")
			t.Setenv("RB_CONFIG_MODE", tc.mode)
			t.Setenv("RB_CAPTURE_CANDIDATES", "")
			script := `#!/bin/sh
set -eu
first=T-00000000-0000-0000-0000-000000000001
second=T-00000000-0000-0000-0000-000000000002
case "$*" in
  "threads export $first "*) echo '{"meta":{"threadAgent":{"pluginAgentModeKey":"quince"}}}'; exit;;
  "threads export $second "*) echo '{"meta":{"threadAgent":{"pluginAgentModeKey":"quince-escalate"}}}'; exit;;
  'threads archive '*) exit;;
esac
echo "$*" >> "$CALLS"
cat >/dev/null
h='{"severity":"high","title":"t","message":"m","suggestion":"s","path":"a.go","startLine":'
case "$*" in
  *'--mode quince-escalate'*)
    case "$SCENARIO" in *fails) exit 1;; esac
    if [ "$SCENARIO" = 'second stalls' ]; then
      # A plugin child holds stdout, but not stderr, after the CLI stops.
      printf '{"type":"system","subtype":"init","session_id":"%s"}\n' "$second"
      sleep 30 2>&- &
      exec sleep 30 2>&-
    fi
    id=$second; answer="{\"summary\":\"two\",\"findings\":[${h}1},${h}3}]}";;
  *) id=$first; answer="{\"summary\":\"one\",\"findings\":[${h}1},${h}2}]}";;
esac
case "$SCENARIO" in full*)
  line=2
  if [ "$id" = "$second" ]; then
    # Repeat the first review's critical on line 2. Ranking before
    # deduplication would drop the only new critical.
    OVERLAPS=$(echo "$OVERLAPS" | sed 's/high/critical/g; s/"startLine":1/"startLine":2/g')
    line=3
  fi
  answer="{\"summary\":\"full\",\"findings\":[${OVERLAPS}${h}4},$(echo "$h" | sed s/high/critical/)${line}}]}";;
esac
printf '{"type":"system","subtype":"init","session_id":"%s"}\n' "$id"
printf '{"type":"result","session_id":"%s","result":"%s"}\n' "$id" "$(printf %s "$answer" | sed 's/"/\\"/g')"
`
			if err := os.WriteFile(filepath.Join(dir, "amp"), []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("RB_REPO", dir)
			t.Setenv("RB_NWO", "org/repo")
			t.Setenv("RB_PR_NUMBER", "1")
			t.Setenv("RB_BASE", "base")
			t.Setenv("RB_HEAD", "head")
			t.Setenv("RB_OUT", filepath.Join(dir, "findings.json"))
			t.Setenv("RB_DIFF", filepath.Join(dir, "diff"))
			diff := "diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -0,0 +1,3 @@\n+one\n+two\n+three\n"
			if err := os.WriteFile(os.Getenv("RB_DIFF"), []byte(diff), 0600); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			if err := run(); err != nil {
				t.Fatal(err)
			}
			if elapsed := time.Since(start); elapsed > 10*time.Second {
				t.Fatalf("run took %s", elapsed)
			}
			calls, _ := os.ReadFile(os.Getenv("CALLS"))
			out, _ := os.ReadFile(os.Getenv("RB_OUT"))
			var got struct{ Findings []finding }
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatal(err)
			}
			var files []string
			for _, f := range got.Findings {
				files = append(files, fmt.Sprintf("%s:%d", f.File, f.StartLine))
			}
			if strings.Count(string(calls), "\n") != tc.calls || strings.Join(files, ",") != strings.Join(tc.files, ",") {
				t.Fatalf("calls: %s findings: %v", calls, files)
			}
			path := filepath.Join(dir, "candidates.json")
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("unexpected default capture: %v", err)
			}
			if tc.mode == "quince" && tc.scenario == "" {
				t.Setenv("RB_CAPTURE_CANDIDATES", "1")
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				if err := run(); err != nil {
					t.Fatalf("capture failure prevented publication: %v", err)
				}
				t.Setenv("RB_OUT", path)
				if err := run(); err == nil || !strings.Contains(err.Error(), "RB_OUT") {
					t.Fatalf("expected output collision, got %v", err)
				}
			}
			if !strings.HasPrefix(tc.scenario, "full") {
				return
			}
			t.Setenv("RB_CAPTURE_CANDIDATES", "1")
			if err := os.Remove(os.Getenv("RB_OUT")); err != nil {
				t.Fatal(err)
			}
			if err := run(); err != nil {
				t.Fatal(err)
			}
			if published, err := os.ReadFile(os.Getenv("RB_OUT")); err != nil || string(published) != string(out) {
				t.Fatalf("published output changed: %v", err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var capture struct{ Findings []finding }
			if err := json.Unmarshal(data, &capture); err != nil {
				t.Fatal(err)
			}
			want := 22
			if tc.mode == "quince-pair" && tc.scenario == "full" {
				want = 44
			}
			if len(capture.Findings) != want {
				t.Fatalf("got %d candidates, want %d", len(capture.Findings), want)
			}
			for i, f := range capture.Findings {
				mode, line := reviews.ReviewMode, 1
				if i >= 22 {
					mode, line = reviews.EscalationMode, 2
				}
				if i%22 == 21 {
					line++
				}
				if f.Producer != mode || f.StartLine != line || f.EndLine != line {
					t.Fatalf("candidate %d: %+v", i, f)
				}
			}
			t.Logf("%d anchored candidates, %d byte-identical published findings", want, len(got.Findings))
		})
	}
}
