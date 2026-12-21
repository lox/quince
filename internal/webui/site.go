package webui

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"slices"
)

//go:embed site.html
var siteHTML string

//go:embed benchmarks.json
var snapshot []byte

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
}

var results benchmarks
var site = template.Must(template.New("site").Parse(siteHTML))

func init() {
	if err := json.Unmarshal(snapshot, &results); err != nil {
		panic(err)
	}
}

// Site only renders the checked-in snapshot. It has no access to account data.
func Site(w http.ResponseWriter, r *http.Request) {
	data := struct {
		Head         template.HTML
		Path, Metric string
		SocialImage  string
		benchmarks
		Last score
	}{Head: template.HTML(Head), Path: r.URL.Path, benchmarks: results, SocialImage: urls["/assets/quince-social.png"]}
	if r.URL.Path == "/benchmarks" {
		data.Models = slices.Clone(results.Models)
		data.Metric = r.URL.Query().Get("metric")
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
