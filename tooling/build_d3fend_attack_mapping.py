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

"""Build threat_analysis/external_data/d3fend_attack_mapping.json.

Source: the MITRE D3FEND enumeration that the CTID Attack Flow Builder (v4)
bundles in ``src/attack_flow_builder/src/assets/configuration/AttackFlowTemplates/
MitreDefend.ts``. The Builder generates that file from the D3FEND API
(``/api/matrix-graph.json`` and the ATT&CK extractor
``/api/offensive-technique/attack/<id>.json``), so it carries the official
ATT&CK -> D3FEND countermeasure links. Reading it from GitHub works where
d3fend.mitre.org is not reachable.

Usage:
    python -m tooling.build_d3fend_attack_mapping            # download from GitHub
    python -m tooling.build_d3fend_attack_mapping --source MitreDefend.ts
"""

import argparse
import csv
import json
import logging
import urllib.request
from datetime import date
from pathlib import Path

logger = logging.getLogger(__name__)

REPO = "center-for-threat-informed-defense/attack-flow"
SOURCE_PATH = "src/attack_flow_builder/src/assets/configuration/AttackFlowTemplates/MitreDefend.ts"
SOURCE_URL = f"https://raw.githubusercontent.com/{REPO}/main/{SOURCE_PATH}"

EXTERNAL_DATA = Path(__file__).resolve().parent.parent / "threat_analysis" / "external_data"
OUTPUT = EXTERNAL_DATA / "d3fend_attack_mapping.json"
D3FEND_CSV = EXTERNAL_DATA / "d3fend.csv"


# Techniques added to D3FEND after the bundled d3fend.csv snapshot: their tactic
# is inferred from the name (Monitoring/Analysis -> Detect, Hardening/Validation
# -> Harden, Restriction/Locking/Link -> Isolate).
TACTIC_FALLBACK = {
    "D3-AEM": "Detect", "D3-APCA": "Detect", "D3-APM": "Detect", "D3-BMA": "Harden",
    "D3-CDP": "Harden", "D3-CFI": "Harden", "D3-DLV": "Harden", "D3-DNL": "Isolate",
    "D3-DRA": "Isolate", "D3-ELM": "Detect", "D3-EMH": "Harden", "D3-EPL": "Isolate",
    "D3-HBWP": "Harden", "D3-MSM": "Detect", "D3-OLV": "Harden", "D3-OMM": "Detect",
    "D3-OPM": "Detect", "D3-OPR": "Isolate", "D3-OVAR": "Isolate", "D3-PEH": "Harden",
    "D3-PHAM": "Detect", "D3-PSM": "Detect", "D3-PUM": "Detect", "D3-RFUM": "Detect",
    "D3-RH": "Harden", "D3-UGPH": "Isolate", "D3-VS": "Detect",
}


def parse_enum_module(text: str) -> dict:
    """Extract the JSON object literal exported by MitreDefend.ts."""
    start = text.index("{")
    end = text.rindex("};") + 1
    return json.loads(text[start:end])


def load_tactics(csv_path: Path) -> dict:
    """D3FEND tactic (Model, Harden, Detect, ...) per technique ID, from d3fend.csv."""
    tactics = {}
    if not csv_path.exists():
        return tactics
    with open(csv_path, encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            if row.get("ID") and row.get("D3FEND Tactic"):
                tactics[row["ID"].strip()] = row["D3FEND Tactic"].strip()
    return tactics


def _ext_id(obj: dict) -> str:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") in ("mitre-attack", "mitre-ics-attack") and ref.get("external_id"):
            return ref["external_id"]
    return ""


def load_via_mitigations(bundle_paths) -> dict:
    """ATT&CK technique -> D3FEND IDs through ATT&CK mitigations (M-codes).

    Uses the ATT&CK ``mitigates`` relationships of the bundled STIX data and the
    D3FEND ATT&CK-mitigation mapping in core/mitre_static_maps.py. These links
    are curated by D3FEND per mitigation, so they rank first.
    """
    import re
    from threat_analysis.core.mitre_static_maps import ATTACK_D3FEND_MAPPING

    by_mitigation = {}
    for key, entries in ATTACK_D3FEND_MAPPING.items():
        m_id = key.split(" ", 1)[0]
        ids = [m.group(1) for m in (re.match(r"^(D3-[A-Z0-9]+)\b", e) for e in entries) if m]
        if ids:
            by_mitigation[m_id] = ids

    result = {}
    for path in bundle_paths:
        if not Path(path).exists():
            continue
        objects = json.loads(Path(path).read_text(encoding="utf-8")).get("objects", [])
        by_stix = {o["id"]: o for o in objects if "id" in o}
        for rel in objects:
            if rel.get("type") != "relationship" or rel.get("relationship_type") != "mitigates":
                continue
            mitigation = by_stix.get(rel.get("source_ref"), {})
            technique = by_stix.get(rel.get("target_ref"), {})
            if technique.get("revoked") or technique.get("x_mitre_deprecated"):
                continue
            ids = by_mitigation.get(_ext_id(mitigation))
            tech_id = _ext_id(technique)
            if ids and tech_id:
                result.setdefault(tech_id, set()).update(ids)
    return {k: sorted(v) for k, v in sorted(result.items())}


def build(enums: dict, tactics: dict, source: str, via_mitigations=None) -> dict:
    countermeasures = {}
    for d3f_id, entry in sorted(enums.get("techniques", {}).items()):
        countermeasures[d3f_id] = {
            "name": entry.get("name", d3f_id),
            "tactic": tactics.get(d3f_id) or TACTIC_FALLBACK.get(d3f_id, ""),
        }
    rel = enums.get("relationships", {}).get("offensiveTechniquesToCountermeasures", {})
    attack_to_d3fend = {
        tech: sorted(set(ids) & set(countermeasures))
        for tech, ids in sorted(rel.items())
    }
    return {
        "source": source,
        "retrieved": date.today().isoformat(),
        "license": "D3FEND (MITRE, MIT licence) via CTID Attack Flow (Apache-2.0)",
        "countermeasures": countermeasures,
        "attack_to_d3fend": {k: v for k, v in attack_to_d3fend.items() if v},
        "attack_to_d3fend_via_mitigations": {
            k: [d for d in v if d in countermeasures]
            for k, v in (via_mitigations or {}).items()
            if any(d in countermeasures for d in v)
        },
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source", help="Local MitreDefend.ts (default: download from GitHub)")
    parser.add_argument("--output", default=str(OUTPUT))
    args = parser.parse_args(argv)

    if args.source:
        text = Path(args.source).read_text(encoding="utf-8")
        source = f"{REPO}/{SOURCE_PATH} (local copy)"
    else:
        with urllib.request.urlopen(SOURCE_URL, timeout=60) as resp:  # noqa: S310 (fixed https URL)
            text = resp.read().decode("utf-8")
        source = SOURCE_URL

    bundles = [EXTERNAL_DATA / "enterprise-attack.json", EXTERNAL_DATA / "ics-attack.json"]
    data = build(parse_enum_module(text), load_tactics(D3FEND_CSV), source, load_via_mitigations(bundles))
    Path(args.output).write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    links = sum(len(v) for v in data["attack_to_d3fend"].values())
    print(f"{len(data['countermeasures'])} countermeasures, "
          f"{len(data['attack_to_d3fend'])} ATT&CK techniques, {links} links, "
          f"{len(data['attack_to_d3fend_via_mitigations'])} techniques via mitigations -> {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
