"""Export public aggregates from the saved ReviewBench checkout, never PR or thread data."""
import json
from pathlib import Path
import runpy
from statistics import mean
import sys

score = runpy.run_path(sys.argv[1])


def row(run):
    tag, label, aux, usable, _ = run
    results, details = score["load"](tag)
    high = results["macro"]["by_severity"]["high"]
    precision, recall = high["grounded_precision"], high["grounded_recall"]
    seconds, count = score["median_time"](aux or tag).split(" s ")
    cost = score["credits"](aux or tag)
    usage = Path(score["DATA"]) / (aux or tag) / "usage.txt"
    priced = sum("$" in line for line in usage.read_text().splitlines()) if usage.exists() else 0
    model, effort = label.split(", ", 1)
    return dict(
        model=model, effort=effort.split()[0],
        precision=round(100 * precision, 1), recall=round(100 * recall, 1),
        f1=round(200 * precision * recall / (precision + recall), 1),
        found=sum(map(len, score["covered"](details, "high").values())),
        total=high["golden_tp_count"], usable=int(usable),
        seconds=int(seconds), timed=int(count.strip("()")), priced=priced,
        cents=round(float(cost[1:]) * 100) if cost.startswith("$") else None,
    )


def subset(rows):
    highs = [r["metrics"]["by_severity"].get("high", {}) for r in rows]
    precisions = [h["grounded_precision"] for h in highs if h.get("grounded_precision") is not None]
    recall = mean(h["grounded_recall"] for h in highs if h.get("grounded_recall") is not None)
    precision = f1 = None
    if precisions:
        p = mean(precisions)
        precision = round(100 * p, 1)
        f1 = round(200 * p * recall / (p + recall), 1) if p + recall else 0
    return dict(usable=len(rows), found=sum(h.get("golden_covered_count", 0) for h in highs),
                total=sum(h.get("golden_tp_count", 0) for h in highs),
                precision=precision, recall=round(100 * recall, 1), f1=f1)


# Split one saved run, never the separately reviewed development cases.
stress = json.loads(Path(__file__).with_name("stress.json").read_text())
full = score["FULL_RUNS"][0]
rows = score["load"](full[0])[0]["per_pr"]
keys = {r["pr_key"] for r in rows}
if len(rows) != 219 or len(keys) != 219 or len(stress) != 4 or len(set(stress)) != 4 or not keys.issuperset(stress):
    sys.exit("Expected 219 distinct PRs including all four stress cases")

# Compare single reviewers using the same rubric and parser.
tags = {"cal-sol62-med", "astra63-med", "neon", "cal-dsflash", "cal-gemhydro", "cal-grok47"}
snapshot = dict(full=row(full),
                standard=subset([r for r in rows if r["pr_key"] not in stress]),
                stress=subset([r for r in rows if r["pr_key"] in stress]),
                models=[row(r) for r in score["RUNS"] if r[0] in tags])
if len(snapshot["models"]) != len(tags) or any(m["cents"] is None for m in snapshot["models"]):
    sys.exit("Incomplete 25-PR comparison: check run tags and recorded usage")
target = Path(__file__).resolve().parents[1] / "internal/webui/benchmarks.json"
target.write_text(json.dumps(snapshot, indent=2) + "\n")
