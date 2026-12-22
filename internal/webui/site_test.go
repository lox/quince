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
			`href="/benchmarks#cost"`, "US$0.51 per review", "25 PRs"}},
		{"/benchmarks", []string{
			report, leaderboard, "36 of 40", "62.7%", "62.0%", "63.7%", "58.2%", "57.8%", "55/67", "51/67", "99.0%",
			`id="cost"`, "US$0.51 per review", "$0.42", "$0.77", "$1.99", `data-mean="0.50512"`, `src="/assets/cost.js?v=`,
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
