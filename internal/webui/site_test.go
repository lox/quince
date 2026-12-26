package webui

import (
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestPublicBenchmarkPages(t *testing.T) {
	const report = `https://github.com/lox/quince-bench/tree/29c19a5963989a0fcb19891904b2c856f5331d29/results`
	const leaderboard = `href="https://review-bench.ai/"`
	for _, tc := range []struct {
		path string
		want []string
	}{
		{"/", []string{`href="` + report + `"`, leaderboard, "36 of 40", "known high-severity bugs", `href="/benchmarks"`, `href="/benchmarks#reviewbench-snapshot"`,
			`href="/benchmarks#cost"`, "US$0.42 per review", "136 completed PRs"}},
		{"/benchmarks", []string{
			`href="` + report + `"`, `href="` + report + `/2026-12-21/"`, "23 December 2026", "Quince d79e996",
			leaderboard, "36 of 40", "62.9–63.9%", "90.0–92.5%", "36–37/40", "55/67", "51/67", "99.0%", "Est. cost/PR",
			`data-label="Claude Fable 5.2"><b>63.9%</b> · 321/502`, "37/40 high", "58.1–69.6%",
			`data-label="Gemini 4 Neon"><b>62.9%</b> · 316/502`, "36/40 high", "57.1–68.7%",
			"167/189", "113/189", "916 advisory claims",
			`id="cost"`, "US$0.42 per review", "$0.37", "$0.67", "$1.05", `data-mean="0.4193847647058824"`, `src="/assets/cost.js?v=`,
			`id="reviewbench-snapshot"`, "21 December 2026", "one local run", "three runs", "OhMyBug", "Qodo",
			`id="models"`, `src="/assets/anchor.js?v=`, "None clearly beat GPT-6.2 Sol", "71.4–73.8%", "60–62/84", "18–21%", "49–58/276", "$1.78", "20.0–30.0%", "$1.68",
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

func TestBenchmarkHeadingLinks(t *testing.T) {
	w := httptest.NewRecorder()
	Site(w, httptest.NewRequest("GET", "/benchmarks", nil))
	page := w.Body.String()
	for _, heading := range strings.Split(page, "<h2")[1:] {
		heading, _, _ = strings.Cut(heading, "</h2>")
		link := regexp.MustCompile(`class="anchor" href="#([^"]+)"`).FindStringSubmatch(heading)
		if link == nil {
			t.Errorf("heading has no link: %s", heading)
		} else if n := strings.Count(page, `id="`+link[1]+`"`); n != 1 {
			t.Errorf("#%s matches %d elements, want 1", link[1], n)
		}
	}
}

func TestReviewerComparison(t *testing.T) {
	w := httptest.NewRecorder()
	Site(w, httptest.NewRequest("GET", "/benchmarks", nil))
	table, _, _ := strings.Cut(w.Body.String(), "</table>")
	rows := strings.Split(table, `<tr class="actionable`)[1:]
	want := [][]string{
		{"GPT-6.2 Sol", "Default", "DeepSeek V4.1 Flash", "62.2–62.9%", "312–316/502", "36/40", "966", "$0.42"},
		{"GPT-6.2 Sol", "Claude Sonnet 5.6", "60.0–60.4%", "301–303/502", "36/40", "971", "$0.61"},
		{"GPT-6.2 Sol", "Alone", "58.0–58.4%", "291–293/502", "35/40", "809", "$0.38"},
		{"Claude Sonnet 5.6", "DeepSeek V4.1 Flash", "55.0–55.4%", "276–278/502", "36/40", "861", "$0.59"},
		{"Claude Sonnet 5.6", "Alone", ">52.0%<", ">261/502<", "36/40", "740", "$0.56"},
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
