package webui

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"os"
	"slices"
)

//go:embed site.html
var siteHTML string

//go:embed bench.html
var benchHTML string

//go:embed benchmarks.json
var snapshot []byte

//go:embed quince-bench.json
var baseline []byte

//go:embed model-trial.json
var modelTrial []byte

type judgeScore struct {
	Judge      string
	Hits, High int
	CI         [2]float64
}

type recallRange struct{ Low, High, Total int }

type reviewers struct {
	Primary, Second   string
	Comments          int
	MedianMS, MeanUSD float64
	Scores            map[string][]judgeScore
}

func (r reviewers) Median() string {
	seconds := int((r.MedianMS + 500) / 1000)
	return fmt.Sprintf("%dm %02ds", seconds/60, seconds%60)
}

type quinceBench struct {
	Quince                                                     string
	PRs, Repositories, Completed, MissedOnFailure, Escalations int
	Bugs, High, HighWithFixPerJudge, HighWithFixInCommon       int
	HighWithBlockingFixPerJudge                                int
	Reviewers                                                  []reviewers
	Blocking                                                   struct {
		Assessor                                                                     string
		Claims, Diagnoses, Warranted, Comments, Checks, Justified                    int
		AdviceOnly, Unclear, JustifiedWithReferenceSeverity, UnauditedAdvisoryClaims int
	}
	Trial trial `json:"-"`
}

type trial struct {
	PRs, Bugs, High int
	Models          []struct {
		Model, Effort    string
		Comments, Claims int
		MeanUSD          float64
		Hits, High, Weak [2]int
	}
}

type score struct {
	Model, Effort                                       string
	Precision                                           *float64
	Recall, F1                                          float64
	Found, Total, Usable, Seconds, Timed, Cents, Priced int
}

func (s score) Dollars() float64 { return float64(s.Cents) / 100 }

func (s score) PrecisionLabel() string {
	if s.Precision == nil {
		return "N/A"
	}
	return fmt.Sprintf("%.1f%%", *s.Precision)
}

type benchmarks struct {
	Full, Standard, Stress score
	Models                 []score
	Bench                  quinceBench
}

func GitHubAppSlug() string {
	return cmp.Or(os.Getenv("QUINCE_GITHUB_APP_SLUG"), "quince-reviewbot")
}

var results benchmarks
var site = template.Must(template.New("site").Funcs(template.FuncMap{
	"githubAppSlug": GitHubAppSlug,
	"percent":       func(n, total int) float64 { return 100 * float64(n) / float64(total) },
	"recallRange": func(a, b, total int) recallRange {
		return recallRange{min(a, b), max(a, b), total}
	},
	"asset": func(path string) string { return urls[path] },
}).Parse(siteHTML + benchHTML))

func init() {
	if err := json.Unmarshal(snapshot, &results); err != nil {
		panic(err)
	}
	if err := json.Unmarshal(baseline, &results.Bench); err != nil {
		panic(err)
	}
	if err := json.Unmarshal(modelTrial, &results.Bench.Trial); err != nil {
		panic(err)
	}
}

// Site only renders the checked-in snapshots. It has no access to account data.
func Site(w http.ResponseWriter, r *http.Request) {
	data := struct {
		Head         template.HTML
		Path, Metric string
		SocialImage  string
		benchmarks
		Last        score
		ShowHistory bool
	}{Head: template.HTML(Head), Path: r.URL.Path, benchmarks: results, SocialImage: urls["/assets/quince-social.png"]}
	if r.URL.Path == "/benchmarks" {
		data.Models = slices.Clone(results.Models)
		data.Metric = r.URL.Query().Get("metric")
		data.ShowHistory = data.Metric != ""
		switch data.Metric {
		case "time":
			slices.SortStableFunc(data.Models, func(a, b score) int { return cmp.Compare(a.Seconds, b.Seconds) })
		case "cost":
			slices.SortStableFunc(data.Models, func(a, b score) int { return cmp.Compare(a.Cents, b.Cents) })
		default:
			data.Metric = "f1"
			slices.SortStableFunc(data.Models, func(a, b score) int { return cmp.Compare(b.F1, a.F1) })
		}
		data.Last = data.Models[len(data.Models)-1]
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := site.Execute(w, data); err != nil {
		slog.Error("render public page", "error", err)
	}
}
