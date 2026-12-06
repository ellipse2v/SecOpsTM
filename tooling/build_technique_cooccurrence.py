# Copyright 2025 ellipse2v
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Build threat_analysis/external_data/technique_cooccurrence.json from MITRE CTID TIE.

The Technique Inference Engine (TIE) dataset lists the ATT&CK techniques observed
together in 6 000+ public CTI reports. From it this script keeps, for each technique
family (T1003 for T1003.001), the families seen in the same report more often than
their own frequency predicts: lift = P(A and B) / (P(A) P(B)). Lift rather than
P(B | A) so that ubiquitous techniques (T1027 obfuscation is in a third of reports)
do not win everywhere. GDAF uses it to prefer, at each hop, a technique that real
intrusions combine with the ones already on the path.

Source: Center for Threat-Informed Defense, Technique Inference Engine,
https://github.com/center-for-threat-informed-defense/technique-inference-engine
(Apache 2.0), data/combined_dataset_full_frequency.json.

    python tooling/build_technique_cooccurrence.py --dataset combined_dataset_full_frequency.json
"""

import argparse
import json
import sys
import urllib.request
from collections import Counter, defaultdict
from itertools import permutations
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "threat_analysis" / "external_data" / "technique_cooccurrence.json"
URL = ("https://raw.githubusercontent.com/center-for-threat-informed-defense/"
       "technique-inference-engine/main/data/combined_dataset_full_frequency.json")
MIN_REPORTS = 5     # a family seen in fewer reports gives unreliable ratios
MIN_PAIR = 3        # pairs seen together fewer times are noise
TOP_PER_FAMILY = 30
MIN_LIFT = 1.2


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path)
    args = ap.parse_args()
    if args.dataset:
        data = json.loads(args.dataset.read_text(encoding="utf-8"))
    else:
        with urllib.request.urlopen(URL, timeout=120) as resp:
            data = json.loads(resp.read())

    single: Counter = Counter()
    pair: Counter = Counter()
    for report in data.get("reports", []):
        fams = {t.split(".", 1)[0] for t in (report.get("mitre_techniques") or {})}
        single.update(fams)
        pair.update(permutations(sorted(fams), 2))

    total = len(data.get("reports", [])) or 1
    table = defaultdict(dict)
    for (a, b), n in pair.items():
        if single[a] < MIN_REPORTS or single[b] < MIN_REPORTS or n < MIN_PAIR:
            continue
        lift = n * total / (single[a] * single[b])
        if lift >= MIN_LIFT:
            table[a][b] = round(lift, 2)
    families = {
        a: dict(sorted(row.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP_PER_FAMILY])
        for a, row in sorted(table.items())
    }
    payload = {
        "source": {
            "name": "MITRE CTID Technique Inference Engine",
            "url": "https://github.com/center-for-threat-informed-defense/technique-inference-engine",
            "license": "Apache-2.0",
            "dataset": data.get("name", ""),
            "dataset_date": data.get("update_date") or data.get("create_date", ""),
            "attack_version": data.get("attack_version", ""),
            "reports": len(data.get("reports", [])),
        },
        "measure": "lift = P(A and B) / (P(A) P(B)) over reports, technique families",
        "families": families,
    }
    OUT.write_text(json.dumps(payload, separators=(",", ":"), sort_keys=True), encoding="utf-8")
    print(f"{OUT}: {len(families)} families from {payload['source']['reports']} reports")
    return 0


if __name__ == "__main__":
    sys.exit(main())
