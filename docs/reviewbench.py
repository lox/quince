"""List ReviewBench cases, or run them with Quince's production reviewer."""
import argparse
import json
from pathlib import Path
import subprocess

parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
parser.add_argument("source", type=Path, help="ReviewBench checkout")
parser.add_argument("preset", choices=("dev", "standard", "stress", "full"))
parser.add_argument("--run", metavar="IMAGE", help="run reviews (spends Amp credits)")
args = parser.parse_args()

dev = args.preset == "dev"
manifest = args.source / "corpus" / ("test/test.json" if dev else "manifest.json")
cases = {}
for index, pr in enumerate(json.loads(manifest.read_text())):
    key = f"{pr['nwo'].replace('/', '_')}_{pr['pr_number']}-{pr['head'][:8]}"
    cases[index] = key

if args.preset in ("standard", "stress"):
    keys = json.loads(Path(__file__).with_name("stress.json").read_text())
    if len(keys) != 4 or len(set(keys)) != 4:
        parser.error("stress.json must contain four distinct PR keys")
    stress = set(keys)
    missing = stress.difference(cases.values())
    if missing:
        parser.error(f"missing stress cases: {', '.join(sorted(missing))}")
    if sum(key in stress for key in cases.values()) != len(stress):
        parser.error("duplicate stress cases in full manifest")
    if args.preset == "standard" and (len(cases) != 219 or len(set(cases.values())) != 219):
        parser.error("standard requires 219 distinct PRs including four stress cases")
    cases = {i: key for i, key in cases.items() if (key in stress) == (args.preset == "stress")}

for index, key in cases.items():
    print(index, key, flush=True)
    if args.run:
        subprocess.run([
            args.source / "scripts/try-agent.sh", args.run,
            "--set", "test" if dev else "full", "--pr", str(index),
            "-e", "AMP_API_KEY", "-e", "RB_CONFIG_MODE=reviewbot-v2",
        ], check=True)
