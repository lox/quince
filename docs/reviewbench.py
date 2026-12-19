"""List ReviewBench cases, or run them with Quince's production reviewer."""
import argparse
import json
from pathlib import Path
import subprocess

STRESS = {
    "DisciplinedSoftware_Codebase-Conversion_1-4b46d68c",
    "WhatIfWeDigDeeper_application-tracker_261-c1bdc879",
    "hoangsonww_Claude-Code-Agent-Monitor_58-cd6b385a",
    "tallclub_matimo_77-7e783139",
}

parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
parser.add_argument("source", type=Path, help="ReviewBench checkout")
parser.add_argument("preset", choices=("dev", "stress", "full"))
parser.add_argument("--run", metavar="IMAGE", help="run reviews (spends Amp credits)")
args = parser.parse_args()

dev = args.preset == "dev"
manifest = args.source / "corpus" / ("test/test.json" if dev else "manifest.json")
cases = {}
for index, pr in enumerate(json.loads(manifest.read_text())):
    key = f"{pr['nwo'].replace('/', '_')}_{pr['pr_number']}-{pr['head'][:8]}"
    if args.preset != "stress" or key in STRESS:
        cases[index] = key

if args.preset == "stress":
    missing = STRESS.difference(cases.values())
    if missing:
        parser.error(f"missing stress cases: {', '.join(sorted(missing))}")
    if len(cases) != len(STRESS):
        parser.error("duplicate stress cases in full manifest")

for index, key in cases.items():
    print(index, key, flush=True)
    if args.run:
        subprocess.run([
            args.source / "scripts/try-agent.sh", args.run,
            "--set", "test" if dev else "full", "--pr", str(index),
            "-e", "AMP_API_KEY", "-e", "RB_CONFIG_MODE=reviewbot-v2",
        ], check=True)
