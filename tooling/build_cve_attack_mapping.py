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

"""Builds threat_analysis/external_data/cve_attack_ctid.json from MITRE CTID's CVE mappings.

Sources (Center for Threat-Informed Defense, Mappings Explorer, Apache 2.0):
- KEV mappings, ATT&CK 16.1, KEV catalogue of 07/28/2025:
  mappings/kev/attack-16.1/kev-07.28.2025/enterprise/kev-07.28.2025_attack-16.1-enterprise.json
- The 2021 ATT&CK to CVE mappings: src/mapex_convert/mappings/Att&ckToCveMappings.csv
  https://github.com/center-for-threat-informed-defense/mappings-explorer

These expert mappings are the "gold set" of Bonhomme & Dulaunoy 2026
(https://arxiv.org/abs/2607.25572), who found the CWE/CAPEC to ATT&CK derivation too
noisy to use. Each CVE keeps the three CTID mapping types: exploitation_technique
(how the flaw is exploited), primary_impact and secondary_impact (what it gives).

    python tooling/build_cve_attack_mapping.py            # downloads both files
    python tooling/build_cve_attack_mapping.py --kev k.json --csv m.csv
"""

import argparse
import csv
import io
import json
import sys
import urllib.request
from pathlib import Path
from typing import Dict, List

BASE = "https://raw.githubusercontent.com/center-for-threat-informed-defense/mappings-explorer/main/"
KEV_PATH = "mappings/kev/attack-16.1/kev-07.28.2025/enterprise/kev-07.28.2025_attack-16.1-enterprise.json"
CSV_PATH = "src/mapex_convert/mappings/Att&ckToCveMappings.csv"
OUT = Path(__file__).resolve().parents[1] / "threat_analysis" / "external_data" / "cve_attack_ctid.json"

TYPES = ("exploitation_technique", "primary_impact", "secondary_impact")
_CSV_COLUMNS = {
    "Exploitation Technique": "exploitation_technique",
    "Primary Impact": "primary_impact",
    "Secondary Impact": "secondary_impact",
}


def _read(local: str, remote: str) -> str:
    if local:
        return Path(local).read_text(encoding="utf-8-sig")
    url = BASE + remote.replace("&", "%26")
    with urllib.request.urlopen(url, timeout=60) as resp:  # noqa: S310 (fixed https URL)
        return resp.read().decode("utf-8-sig")


def _add(out: Dict[str, Dict[str, List[str]]], cve: str, kind: str, tech: str) -> None:
    cve, tech = cve.strip().upper(), tech.strip().upper()
    if not cve.startswith("CVE-") or not tech.startswith("T") or kind not in TYPES:
        return
    techniques = out.setdefault(cve, {}).setdefault(kind, [])
    if tech not in techniques:
        techniques.append(tech)


def build(kev_text: str, csv_text: str) -> Dict[str, Dict[str, List[str]]]:
    mappings: Dict[str, Dict[str, List[str]]] = {}
    for obj in json.loads(kev_text).get("mapping_objects", []):
        _add(mappings, obj.get("capability_id", ""), obj.get("mapping_type", ""),
             obj.get("attack_object_id") or "")
    for row in csv.DictReader(io.StringIO(csv_text)):
        for column, kind in _CSV_COLUMNS.items():
            for tech in (row.get(column) or "").split(";"):
                if tech.strip():
                    _add(mappings, row.get("CVE ID", ""), kind, tech)
    return {cve: {k: sorted(v) for k, v in sorted(kinds.items())} for cve, kinds in sorted(mappings.items())}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--kev", default="", help="Local copy of the KEV mapping JSON.")
    parser.add_argument("--csv", default="", help="Local copy of Att&ckToCveMappings.csv.")
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args(argv)
    mappings = build(_read(args.kev, KEV_PATH), _read(args.csv, CSV_PATH))
    payload = {
        "source": "MITRE Center for Threat-Informed Defense, Mappings Explorer (Apache 2.0): "
                  "KEV mappings 07/28/2025 for ATT&CK 16.1, and the 2021 ATT&CK to CVE mappings. "
                  "https://github.com/center-for-threat-informed-defense/mappings-explorer",
        "mapping_types": list(TYPES),
        "mappings": mappings,
    }
    args.out.write_text(json.dumps(payload, indent=1, sort_keys=False) + "\n", encoding="utf-8")
    print(f"{len(mappings)} CVEs written to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
