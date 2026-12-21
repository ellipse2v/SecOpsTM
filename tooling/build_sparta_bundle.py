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

"""Build threat_analysis/external_data/sparta-attack.json from the official SPARTA STIX.

SPARTA (Space Attack Research and Tactic Analysis) is published by The Aerospace
Corporation. Download the STIX bundle in a browser from
https://sparta.aerospace.org/download/STIX?f=latest (about 5 MB), then run:

    python tooling/build_sparta_bundle.py path/to/sparta.json

The output keeps only the techniques and sub-techniques (no countermeasures,
indicators or relationships), with a one-sentence description, so the file
stays small enough to ship in the package. See
threat_analysis/external_data/NOTICE_SPARTA.md for the SPARTA licence.
"""

import argparse
import datetime
import json
import re
from pathlib import Path
from typing import Dict, Iterable, List, Tuple

OUTPUT = Path(__file__).resolve().parent.parent / "threat_analysis" / "external_data" / "sparta-attack.json"
SOURCE_URL = "https://sparta.aerospace.org/download/STIX?f=latest"

# Official SPARTA tactic identifiers (https://sparta.aerospace.org/tactic/ST0001 ...).
TACTIC_IDS: Dict[str, str] = {
    "reconnaissance": "ST0001",
    "resource-development": "ST0002",
    "initial-access": "ST0003",
    "execution": "ST0004",
    "persistence": "ST0005",
    "defense-evasion": "ST0006",
    "lateral-movement": "ST0007",
    "exfiltration": "ST0008",
    "impact": "ST0009",
}


def first_sentence(text: str, limit: int = 220) -> str:
    """Return the first sentence of a SPARTA description, capped at ``limit`` chars."""
    text = re.sub(r"\s+", " ", text or "").strip()
    match = re.match(r"^.{20,}?[.!?](?=\s|$)", text)
    sentence = match.group(0) if match else text
    if len(sentence) > limit:
        sentence = re.sub(r"\s+\S*$", "", sentence[: limit - 3]) + "..."
    return sentence.replace("\t", " ")


def phase_slug(phase_name: str) -> str:
    return phase_name.strip().lower().replace(" ", "-")


def entries_from_stix(stix: dict) -> Tuple[str, List[Tuple[str, str, List[str], str]]]:
    """Extract (version, [(id, name, phase slugs, description)]) from the official bundle."""
    version = ""
    entries = []
    for obj in stix.get("objects", []):
        if obj.get("type") == "x-sparta-collection":
            version = obj.get("x_sparta_version", "")
        if obj.get("type") != "attack-pattern" or not obj.get("kill_chain_phases"):
            continue  # objects without phases are SPARTA "threats" (SV-xx), not techniques
        phases = [phase_slug(p["phase_name"]) for p in obj["kill_chain_phases"]]
        entries.append((obj["x_mitre_id"], obj["name"], phases, first_sentence(obj.get("description", ""))))
    return version, entries


def build_bundle(version: str, entries: Iterable[Tuple[str, str, List[str], str]], retrieved: str) -> dict:
    """Build the compact STIX bundle that SecOpsTM loads."""
    objects = []
    for tech_id, name, phases, description in sorted(entries):
        unknown = [p for p in phases if p not in TACTIC_IDS]
        if unknown:
            raise ValueError(f"{tech_id}: unknown SPARTA tactic(s) {unknown}")
        objects.append({
            "type": "attack-pattern",
            "id": f"attack-pattern--sparta-{tech_id}",
            "name": name,
            "description": description,
            "x_sparta_is_subtechnique": "." in tech_id,
            "x_sparta_deprecated": name.startswith("[DEPRECATED]"),
            "kill_chain_phases": [
                {"kill_chain_name": "sparta", "phase_name": p, "sparta_tactic_id": TACTIC_IDS[p]}
                for p in phases
            ],
            "external_references": [{
                "source_name": "sparta",
                "external_id": tech_id,
                "url": f"https://sparta.aerospace.org/technique/{tech_id.replace('.', '/')}/",
            }],
        })
    return {
        "type": "bundle",
        "id": f"bundle--sparta-{version}",
        "spec_version": "2.1",
        "x_sparta_version": version,
        "x_sparta_source": SOURCE_URL,
        "x_sparta_retrieved": retrieved,
        "x_notice": "The Aerospace Corporation. This work is reproduced and distributed with the "
                    "permission of The Aerospace Corporation. See NOTICE_SPARTA.md.",
        "objects": objects,
    }


def write_bundle(bundle: dict, output: Path = OUTPUT) -> None:
    output.write_text(json.dumps(bundle, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("stix_file", type=Path, help="Official SPARTA STIX bundle (JSON)")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    stix = json.loads(args.stix_file.read_text(encoding="utf-8"))
    version, entries = entries_from_stix(stix)
    bundle = build_bundle(version, entries, datetime.date.today().isoformat())
    write_bundle(bundle, args.output)
    print(f"SPARTA {version}: {len(bundle['objects'])} techniques written to {args.output}")


if __name__ == "__main__":
    main()
