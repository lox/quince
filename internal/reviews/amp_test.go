package reviews

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCLIStreamAndEnvironmentIsolation(t *testing.T) {
	t.Setenv("GITHUB_PRIVATE_KEY", "must-not-reach-child")
	t.Setenv("QUINCE_STORAGE_KEY", "must-not-reach-child")
	t.Setenv("AMP_THREAD_ID", "must-not-reach-child")
	for _, tc := range []struct {
		name, mode, resultID string
		omitInit             bool
		wantErr              bool
	}{
		{"valid", "reviewbot-v1", testThread, false, false},
		{"mode-fallback", "medium", testThread, false, true},
		{"wrong-result-thread", "reviewbot-v1", "T-00000000-0000-0000-0000-000000000456", false, true},
		{"no-init", "reviewbot-v1", testThread, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			init, _ := json.Marshal(map[string]any{"type": "system", "subtype": "init", "agent_mode": tc.mode, "session_id": testThread})
			result, _ := json.Marshal(map[string]any{"type": "result", "session_id": tc.resultID, "is_error": false, "result": `{"summary":"ok","findings":[]}`, "num_turns": 2})
			// Real CLI shape: uncached, cache-write and cache-read input all count.
			assistant := `{"type":"assistant","message":{"usage":{"input_tokens":5,"cache_creation_input_tokens":300,"cache_read_input_tokens":4000,"output_tokens":20}},"session_id":"` + testThread + `"}`
			script := "#!/bin/sh\nset -eu\ntest -z \"${GITHUB_PRIVATE_KEY:-}${QUINCE_STORAGE_KEY:-}${AMP_THREAD_ID:-}\"\ntest \"$AMP_API_KEY\" = 'tenant-execution-key'\ntest \"$PWD\" = \"$HOME\"\ncat >/dev/null\n"
			if !tc.omitInit {
				script += "printf '%s\\n' '" + string(init) + "' '" + assistant + "' '" + assistant + "'\n"
			}
			script += "printf '%s\\n' '" + string(result) + "'\n"
			binary := filepath.Join(t.TempDir(), "amp")
			if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			seen := ""
			var usage []StreamUsage
			output, err := (CLI{Binary: binary}).Execute(t.Context(), "tenant-execution-key", "reviewbot-v1", Job{Project: "workspace/project", Visibility: "private"}, func(id string) error { seen = id; return nil }, func(id string, u StreamUsage) {
				if id != testThread {
					t.Errorf("usage for %s", id)
				}
				usage = append(usage, u)
			})
			if (err != nil) != tc.wantErr {
				t.Fatalf("output %q error %v", output, err)
			}
			if !tc.wantErr && (seen != testThread || output != `{"summary":"ok","findings":[]}`) {
				t.Fatal("stream result lost")
			}
			if tc.name == "valid" && !slices.Equal(usage, []StreamUsage{{InputTokens: 8610, OutputTokens: 40, Turns: 2}}) {
				t.Fatalf("stream usage %+v", usage)
			}
			if tc.omitInit && usage != nil {
				t.Fatal("usage reported for an unidentified stream")
			}
		})
	}
}

func TestCLIAsksOnceToResendInvalidJSON(t *testing.T) {
	valid := `{"summary":"ok","findings":[]}`
	for _, tc := range []struct {
		name, resent, want string
	}{
		{"resent answer is valid", valid, valid},
		{"resent answer is still invalid", "Still prose", "Still prose"},
		{"resend stream is lost", "", "Here is my review: " + valid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			init, _ := json.Marshal(map[string]any{"type": "system", "subtype": "init", "agent_mode": "reviewbot-v1", "session_id": testThread})
			first, _ := json.Marshal(map[string]any{"type": "result", "session_id": testThread, "result": "Here is my review: " + valid})
			resent, _ := json.Marshal(map[string]any{"type": "result", "session_id": testThread, "result": tc.resent})
			if tc.resent == "" {
				resent = nil // The stream ends without a result.
			}
			// Each call logs its arguments and prompt; a continuation of the same thread gets the resent answer.
			script := strings.NewReplacer("DIR", dir, "INIT", string(init), "THREAD", testThread, "RESENT", string(resent), "FIRST", string(first)).Replace(`#!/bin/sh
set -eu
echo "$*" >> DIR/calls
cat >> DIR/prompts
echo >> DIR/prompts
printf '%s\n' 'INIT'
case "$*" in "threads continue THREAD "*) printf '%s\n' 'RESENT' ;; *) printf '%s\n' 'FIRST' ;; esac
`)
			binary := filepath.Join(dir, "amp")
			if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			output, err := (CLI{Binary: binary}).Execute(t.Context(), "key", "reviewbot-v1", Job{Project: "workspace/project", Visibility: "private"}, func(string) error { return nil }, func(string, StreamUsage) {})
			if err != nil || output != tc.want {
				t.Fatalf("output %q error %v", output, err)
			}
			calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
			prompts, _ := os.ReadFile(filepath.Join(dir, "prompts"))
			if n := strings.Count(string(calls), "\n"); n != 2 || !strings.Contains(string(prompts), "not valid review JSON (invalid review JSON)") {
				t.Fatalf("%d calls, prompts %q", n, prompts)
			}
		})
	}
}

func TestCLITruncationAndTimeoutNeverReturnSuccess(t *testing.T) {
	for _, block := range []bool{false, true} {
		binary := filepath.Join(t.TempDir(), "amp")
		script := "#!/bin/sh\ncat >/dev/null\n"
		if block {
			script += "exec sleep 20\n"
		}
		if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		_, err := (CLI{Binary: binary}).Execute(ctx, "fake-key", "reviewbot-v1", Job{}, func(string) error { return nil }, func(string, StreamUsage) {})
		cancel()
		if block {
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("timeout: %v", err)
			}
		} else if !errors.Is(err, errAmbiguous) {
			t.Fatalf("truncation: %v", err)
		}
	}
}

func TestUsageDistinguishesCreditsAndProviderEstimate(t *testing.T) {
	report := "Cost: $1.23\nInput tokens: 1,234\nOutput tokens: 23\nRequests: 4\n"
	for _, tc := range []struct {
		suffix   string
		estimate *float64
	}{
		{"Est. list price: N/A", nil},
		{"Est. list price: $3.45", new(3.45)},
		{"| Model | Est. list price |\n| --- | --- |\n| first | $1.25 |\n| second | $2.50 |\n", new(3.75)},
		{"| Model | Est. list price |\n| --- | --- |\n| first | $1.25 |\n| second | N/A |\n", nil},
	} {
		u, err := parseUsage(report + tc.suffix)
		if err != nil {
			t.Fatal(err)
		}
		if u.CostUSD != 1.23 || u.InputTokens != 1234 || u.Requests != 4 || ((u.ProviderEstimateUSD == nil) != (tc.estimate == nil)) {
			t.Fatalf("usage %+v", u)
		}
		if tc.estimate != nil && *u.ProviderEstimateUSD != *tc.estimate {
			t.Fatal("estimate conflated with credits")
		}
	}
}

func TestStoppedRequiresIdleExecutor(t *testing.T) {
	// Shapes taken from `amp threads export` output.
	export := func(state, last string) string {
		return `{"id":"T-1","meta":{"lastKnownAgentState":{"state":"` + state + `","messageID":"M-1"}},"messages":[{"role":"user","content":[]}` + last + `]}`
	}
	for _, tc := range []struct {
		name, export string
		want         bool
	}{
		{"finished", export("idle", `,{"role":"assistant","state":{"type":"complete","stopReason":"end_turn"}}`), true},
		{"orb-booting-after-detach", export("working", ""), false},
		{"running-tools", export("running_tools", `,{"role":"assistant","state":{"type":"complete","stopReason":"tool_use"}}`), false},
		{"no-agent-state", `{"meta":{},"messages":[]}`, false},
	} {
		got, err := parseStopped([]byte(tc.export))
		if err != nil || got != tc.want {
			t.Errorf("%s: got %v, %v", tc.name, got, err)
		}
	}
	if _, err := parseStopped([]byte("Error: thread not found")); err == nil {
		t.Error("unreadable export treated as a state")
	}
}

func TestCLIRejectsDuplicateInitAndWrongContinuation(t *testing.T) {
	init := `{"type":"system","subtype":"init","agent_mode":"reviewbot-v1","session_id":"` + testThread + `"}`
	result := `{"type":"result","session_id":"` + testThread + `","result":"incorrect success"}`
	other := "T-00000000-0000-0000-0000-000000000456"
	for _, tc := range []struct{ expected, second string }{{"", testThread}, {other, testThread}, {"", other}} {
		binary := filepath.Join(t.TempDir(), "amp")
		second := strings.Replace(init, testThread, tc.second, 1)
		script := "#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '" + init + "' '" + second + "' '" + result + "'\n"
		if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		_, _, err := (CLI{Binary: binary}).execute(t.Context(), "fake-key", "reviewbot-v1", nil, "prompt", tc.expected, func(id string) error { seen[id] = true; return nil }, func(string, StreamUsage) {})
		if !errors.Is(err, errAmbiguous) {
			t.Fatalf("invalid stream became successful: %v", err)
		}
		if !seen[testThread] || tc.expected == "" && !seen[tc.second] {
			t.Fatal("valid but unexpected thread was not recorded")
		}
	}
}

func TestFindingValidationAndChangedLines(t *testing.T) {
	valid := `{"summary":"ok","findings":[{"severity":"high","title":"bug","message":"impact","suggestion":"fix","path":"a.go","startLine":3,"endLine":4}]}`
	for _, bad := range []string{strings.Replace(valid, `"high"`, `"severe"`, 1), strings.Replace(valid, `"a.go"`, `"../a.go"`, 1), strings.Replace(valid, `"startLine":3`, `"startLine":0`, 1), strings.Replace(valid, `"endLine":4`, `"endLine":2`, 1), `{"summary":"ok","findings":null}`} {
		if _, err := ParseResult(bad); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	result, err := ParseResult("```json\n" + valid + "\n```")
	if err != nil {
		t.Fatal(err)
	}
	lines := ChangedLines("@@ -2,2 +2,3 @@\n context\n-old\n+one\n+two\n@@ -20,1 +21,2 @@\n context\n+later")
	if len(lines) != 3 || !lines[3] || !lines[4] || !lines[22] {
		t.Fatalf("lines: %+v", lines)
	}
	_, conclusion, _ := Finalize(result, map[string]map[int]bool{"a.go": lines}, "critical")
	if conclusion != "neutral" {
		t.Fatal(conclusion)
	}
	_, conclusion, _ = Finalize(result, map[string]map[int]bool{"a.go": lines}, "high")
	if conclusion != "failure" {
		t.Fatal(conclusion)
	}
	_, conclusion, omitted := Finalize(result, map[string]map[int]bool{"a.go": {4: true}}, "high")
	if conclusion != "success" || omitted != 1 {
		t.Fatal("unchanged finding affected conclusion")
	}
}

func FuzzParseResult(f *testing.F) {
	f.Add(`{"summary":"ok","findings":[]}`)
	f.Add(`{"summary":"ok","findings":[{"severity":"high","title":"bug","message":"impact","suggestion":"fix","path":"a.go","startLine":3,"endLine":4}]}`)
	f.Fuzz(func(t *testing.T, text string) {
		r, err := ParseResult(text)
		if err != nil {
			return
		}
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		again, err := ParseResult(string(raw))
		if err != nil || len(again.Findings) != len(r.Findings) {
			t.Fatal("valid result does not round-trip")
		}
	})
}
