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

"""The shipped SPARTA bundle must be the real SPARTA, and every SPARTA id used in the
repository must exist in it.

Until December 2026 sparta-attack.json was a hand-written list of 26 entries whose ids
did not match SPARTA (EX-0009 was "Telecommand Injection" instead of "Exploit Code
Flaws", IA-0006 "RF Jamming" instead of "Compromise Hosted Payload"...).
"""

import json
import re
import sys
from pathlib import Path

import pytest
import yaml

from threat_analysis.core.asset_technique_mapper import SPARTA_TACTIC_IDS, AssetTechniqueMapper

ROOT = Path(__file__).resolve().parent.parent
EXTERNAL = ROOT / "threat_analysis" / "external_data"
SPARTA_ID = re.compile(r"\b(?:REC|RD|IA|EX|EXF|PER|DE|LM|IMP)-\d{4}(?:\.\d{2})?\b")


@pytest.fixture(scope="module")
def bundle():
    return json.loads((EXTERNAL / "sparta-attack.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def techniques(bundle):
    out = {}
    for obj in bundle["objects"]:
        tech_id = next(r["external_id"] for r in obj["external_references"] if r["source_name"] == "sparta")
        out[tech_id] = obj
    return out


def test_bundle_is_official_sparta_v4(bundle, techniques):
    assert bundle["x_sparta_version"] == "v4.0.1"
    assert len(techniques) == 226


@pytest.mark.parametrize("tech_id,name", [
    ("EX-0009", "Exploit Code Flaws"),
    ("EX-0001.01", "Command Packets"),
    ("EX-0016", "Jamming"),
    ("EX-0012.06", "Science/Payload Data"),
    ("IA-0006", "Compromise Hosted Payload"),
    ("IA-0007", "Compromise Ground System"),
    ("IA-0009.03", "User Segment"),
    ("EX-0010.02", "Wiper Malware"),
])
def test_known_ids_have_their_official_names(techniques, tech_id, name):
    assert techniques[tech_id]["name"] == name


def test_tactic_ids_are_the_official_ones(techniques):
    official = {
        "reconnaissance": "ST0001", "resource-development": "ST0002", "initial-access": "ST0003",
        "execution": "ST0004", "persistence": "ST0005", "defense-evasion": "ST0006",
        "lateral-movement": "ST0007", "exfiltration": "ST0008", "impact": "ST0009",
    }
    assert SPARTA_TACTIC_IDS == official
    for obj in techniques.values():
        for phase in obj["kill_chain_phases"]:
            assert official[phase["phase_name"]] == phase["sparta_tactic_id"]


def test_notice_ships_with_the_bundle():
    notice = (EXTERNAL / "NOTICE_SPARTA.md").read_text(encoding="utf-8")
    assert "The Aerospace Corporation" in notice
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "external_data/NOTICE_SPARTA.md" in pyproject


def _files_using_sparta_ids():
    files = [EXTERNAL / "stride_to_sparta.json", ROOT / "threat_analysis" / "config" / "asset_types_community.yaml",
             ROOT / "threat_analysis" / "config" / "prompts.yaml"]
    files += sorted((ROOT / "threatModel_Template").rglob("*.yaml"))
    files += sorted((ROOT / "threatModel_Template").rglob("*.md"))
    return [f for f in files if SPARTA_ID.search(f.read_text(encoding="utf-8"))]


@pytest.mark.parametrize("path", _files_using_sparta_ids(), ids=lambda p: str(p.relative_to(ROOT)))
def test_every_sparta_id_in_the_repository_exists_and_is_current(techniques, path):
    used = set(SPARTA_ID.findall(path.read_text(encoding="utf-8")))
    missing = sorted(i for i in used if i not in techniques)
    deprecated = sorted(i for i in used if i in techniques and techniques[i]["x_sparta_deprecated"])
    assert not missing, f"{path.name}: ids not in SPARTA {missing}"
    assert not deprecated, f"{path.name}: deprecated SPARTA ids {deprecated}"


def test_mapper_skips_deprecated_and_boosts_sparta_key_techniques():
    AssetTechniqueMapper._raw_sparta_techniques = None
    AssetTechniqueMapper._asset_types = None
    mapper = AssetTechniqueMapper()
    techs = mapper.get_techniques("ground-station", {}, hop_position="entry", top_k=300)
    ids = {t.id for t in techs}
    assert ids, "ground-station must get SPARTA techniques"
    deprecated = {f"IMP-000{n}" for n in range(1, 7)}
    assert not ids & deprecated, "deprecated IMP-0001..0006 must be skipped"
    top = mapper.get_techniques("ground-station", {}, hop_position="entry", top_k=5)
    assert any(t.id in {"IA-0007", "IA-0007.02"} for t in top)


def test_builder_reproduces_the_shipped_bundle(bundle):
    sys.path.insert(0, str(ROOT / "tooling"))
    try:
        import build_sparta_bundle as builder
    finally:
        sys.path.pop(0)
    entries = [
        (
            next(r["external_id"] for r in o["external_references"] if r["source_name"] == "sparta"),
            o["name"],
            [p["phase_name"] for p in o["kill_chain_phases"]],
            o["description"],
        )
        for o in bundle["objects"]
    ]
    rebuilt = builder.build_bundle(bundle["x_sparta_version"], entries, bundle["x_sparta_retrieved"])
    assert rebuilt == bundle
    # A minimal official-format object goes through entries_from_stix unchanged.
    version, parsed = builder.entries_from_stix({"objects": [
        {"type": "x-sparta-collection", "x_sparta_version": "v9"},
        {"type": "attack-pattern", "x_mitre_id": "EX-0016", "name": "Jamming",
         "description": "Jamming is an attack.  More text.",
         "kill_chain_phases": [{"kill_chain_name": "sparta", "phase_name": "Execution"}]},
        {"type": "attack-pattern", "x_mitre_id": "SV-AC-3", "name": "SV-AC-3"},
    ]})
    assert version == "v9"
    assert parsed == [("EX-0016", "Jamming", ["execution"], "Jamming is an attack.")]


def test_satellite_template_actor_tactics_exist_in_sparta():
    ctx = yaml.safe_load((ROOT / "threatModel_Template" / "Satellite_Ground_Segment" / "context"
                          / "satellite_context.yaml").read_text(encoding="utf-8"))
    for actor in ctx["threat_actors"]:
        for tactic in actor.get("capable_tactics", []):
            assert tactic in SPARTA_TACTIC_IDS, f"{actor['id']}: {tactic} is not a SPARTA tactic"
