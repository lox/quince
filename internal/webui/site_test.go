package webui

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPublicBenchmarkPages(t *testing.T) {
	const report = `href="https://github.com/lox/quince-bench/tree/810b2369d7d001e031a7575925a098b0faf362d6/results/2026-12-21/"`
	const leaderboard = `href="https://review-bench.ai/"`
	for _, tc := range []struct {
		path string
		want []string
	}{
		{"/", []string{report, leaderboard, "36 of 40", "known high-severity bugs", `href="/benchmarks"`, `href="/benchmarks#reviewbench-snapshot"`,
			`href="/benchmarks#cost"`, "US$0.42 per review", "136 completed PRs"}},
		{"/benchmarks", []string{
			report, leaderboard, "36 of 40", "63.7%", "Fable 37/40", "Neon 36/40", "55/67", "51/67", "99.0%", "Est. cost/PR",
			`id="cost"`, "US$0.42 per review", "$0.37", "$0.67", "$1.05", `data-mean="0.4193847647058824"`, `src="/assets/cost.js?v=`,
			`id="reviewbench-snapshot"`, "21 December 2026", "one local run", "three runs", "OhMyBug", "Qodo",
			"<td>75.0%</td><td>99.0%</td><td>60.4%</td>",
		}},
		{"/benchmarks?metric=cost", []string{`id="reviewbench" open`, "Cost per review", "$0.11"}},
		{"/benchmarks?metric=time", []string{`id="reviewbench" open`, "Median time", "53 s"}},
	} {
		w := httptest.NewRecorder()
		Site(w, httptest.NewRequest("GET", tc.path, nil))
		page := w.Body.String()
		for _, text := range append(tc.want, "</html>") {
			if !strings.Contains(page, text) {
				t.Errorf("%s: missing %q", tc.path, text)
			}
		}
		if strings.Contains(page, "ZgotmplZ") {
			t.Errorf("%s: rejected template value", tc.path)
		}
	}
}

func TestReviewerComparison(t *testing.T) {
	w := httptest.NewRecorder()
	Site(w, httptest.NewRequest("GET", "/benchmarks", nil))
	rows := strings.Split(w.Body.String(), `<tr class="actionable`)[1:]
	want := [][]string{
		{"GPT-6.2 Sol", "Default", "DeepSeek V4.1 Flash", "62.7%", "62.0%", "36/40", "963", "$0.42"},
		{"GPT-6.2 Sol", "Claude Sonnet 5.6", "60.4%", "60.0%", "36/40", "969", "$0.61"},
		{"GPT-6.2 Sol", "Alone", "58.2%", "57.8%", "35/40", "807", "$0.38"},
		{"Claude Sonnet 5.6", "DeepSeek V4.1 Flash", "55.2%", "54.8%", "36/40", "859", "$0.59"},
		{"Claude Sonnet 5.6", "Alone", "52.0%", "52.0%", "36/40", "739", "$0.56"},
	}
	if len(rows) != len(want) {
		t.Fatalf("got %d reviewer rows, want %d", len(rows), len(want))
	}
	for i, fields := range want {
		row, _, _ := strings.Cut(rows[i], "</tr>")
		for _, field := range fields {
			_, rest, ok := strings.Cut(row, field)
			if !ok {
				t.Errorf("reviewer row %d: missing or misplaced %q", i+1, field)
				break
			}
			row = rest
		}
	}
}
