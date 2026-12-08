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

"""Build threat_analysis/external_data/threat_knowledge.json: short threat reference cards.

Sources, each reduced to an ID, a name and one or two sentences:

- MITRE ATLAS (attacks on AI systems), Apache 2.0:
  https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/ATLAS.yaml
- CWE view 1008, Architectural Concepts: https://cwe.mitre.org/data/csv/1008.csv.zip (unzipped)
- MITRE EMB3D (embedded devices), names only: its repository states no licence.
  https://github.com/mitre/emb3d/blob/main/assets/emb3d-stix-2.0.1.json
- CAPEC, from external_data.
- OWASP API Security Top 10 2023 and the LINDDUN privacy categories, described in our words.

Usage: python tooling/build_threat_knowledge.py ATLAS.yaml 1008.csv emb3d-stix-2.0.1.json
"""

import csv
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterator, List

import yaml

DATA = Path(__file__).resolve().parents[1] / "threat_analysis" / "external_data"
OUT = DATA / "threat_knowledge.json"
MAX_CHARS = 260

OWN_WORDS = {
    "OWASP API": """
API1|Broken object level authorization|A user reads or changes another user's object by changing its identifier.
API2|Broken authentication|Tokens or login flows let an attacker act as another user.
API3|Broken object property level authorization|A client reads or sets fields of an object it should not.
API4|Unrestricted resource consumption|Requests exhaust capacity or run up the bill.
API5|Broken function level authorization|A normal user calls an administrative function.
API6|Unrestricted access to sensitive business flows|Automation abuses a legitimate flow such as purchase, vote or booking.
API7|Server side request forgery|A user-supplied URL makes the server reach internal services.
API8|Security misconfiguration|An unsafe default or option in the API stack exposes it.
API9|Improper inventory management|An old or undocumented API version stays reachable.
API10|Unsafe consumption of APIs|Data from a third-party API is trusted without checks.""",
    "LINDDUN": """
L|Linking|Records about a person are combined across services and reveal more than each one alone.
I|Identifying|A person is identified in data that was meant to be anonymous or pseudonymous.
Nr|Non-repudiation|Logs or signatures prove what a person did when they need to be able to deny it.
D|Detecting|Observing that a record or a message exists reveals something about a person.
Dd|Data disclosure|More personal data is collected, kept or shared than the purpose needs.
U|Unawareness|People do not know, or cannot control, how their data is used.
Nc|Non-compliance|Personal data is processed without a legal basis or against the stated policy.""",
}


def _short(text: Any) -> str:
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", str(text or ""))
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", text)).strip()
    if len(text) <= MAX_CHARS:
        return text
    cut = text[:MAX_CHARS]
    return cut[: cut.rfind(". ") + 1] or cut[: cut.rfind(" ")] + "…"


def _card(source: str, ref: str, name: str, text: Any = "") -> Dict[str, str]:
    return {"source": source, "id": ref, "name": name.strip(), "text": _short(text)}


def _atlas(node: Any) -> Iterator[Dict[str, str]]:
    if isinstance(node, dict):
        if re.match(r"AML\.T\d", str(node.get("id", ""))) and node.get("name") and node.get("description"):
            yield _card("ATLAS", node["id"], node["name"], node["description"])
        for value in node.values():
            yield from _atlas(value)
    elif isinstance(node, list):
        for value in node:
            yield from _atlas(value)


def _mitre_csv(path: Path, source: str) -> Iterator[Dict[str, str]]:
    with open(path, encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            yield _card(source, f"{source}-{next(iter(row.values()))}", row["Name"], row["Description"])


def build(atlas: Path, cwe: Path, emb3d: Path) -> List[Dict[str, str]]:
    cards = list(_atlas(yaml.safe_load(atlas.read_text(encoding="utf-8"))))
    cards += _mitre_csv(cwe, "CWE")
    cards += _mitre_csv(DATA / "CAPEC_VIEW_ATT&CK_Related_Patterns.csv", "CAPEC")
    for obj in json.loads(emb3d.read_text(encoding="utf-8"))["objects"]:
        if obj.get("type") == "vulnerability":
            cards.append(_card("EMB3D", obj.get("x_mitre_emb3d_threat_id", ""), obj["name"]))
    for source, lines in OWN_WORDS.items():
        cards += [_card(source, *line.split("|")) for line in lines.strip().splitlines()]
    return list({(c["source"], c["id"], c["name"]): c for c in cards}.values())


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    result = build(*(Path(a) for a in sys.argv[1:]))
    OUT.write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(result)} cards written to {OUT}")
