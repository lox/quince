package webui

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPublicBenchmarkPages(t *testing.T) {
	const report = `href="https://github.com/lox/quince-bench/tree/810b2369d7d001e031a7575925a098b0faf362d6/results/2026-12-21/"`
	for _, tc := range []struct {
		path string
		want []string
	}{
		{"/", []string{report, "36 of 40", "known high-severity bugs", `href="/benchmarks"`}},
		{"/benchmarks", []string{report, "36 of 40", "62.7%", "62.0%", "63.7%", "58.2%", "57.8%", "55/67", "51/67", "99.0%"}},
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
