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

"""Generated .afb and STIX files conform to CTID Attack Flow v4.0.

The expectations below are copied from the Attack Flow Builder v4 sources
(center-for-threat-informed-defense/attack-flow, commit 5f904bb, 2026-11-16):
AttackFlowTemplates/AttackFlow.ts, AttackFlowObjects.ts, AnchorFormat.ts, and
stix/attack-flow-schema-2.0.0.json. They are written out here, not imported
from generation/afb_format.py, so a drift in either side fails the test.
"""

import json
import re
from unittest.mock import MagicMock

import pytest

from threat_analysis.core.asset_technique_mapper import ScoredTechnique
from threat_analysis.core.d3fend_mapping import countermeasure, countermeasures_for
from threat_analysis.core.gdaf_engine import AttackHop, AttackScenario
from threat_analysis.generation.attack_flow_builder import AttackFlowBuilder
from threat_analysis.generation.attack_flow_generator import AttackFlowGenerator
from threat_analysis.generation.stix_generator import StixGenerator

# --- Attack Flow Builder v4 templates -------------------------------------

FLOW_PROPERTIES = [
    "name", "description", "tags", "author", "scope", "classification",
    "ttp_frameworks", "external_references", "created",
]
BLOCK_PROPERTIES = {
    "action": ["name", "ttp", "description", "confidence", "execution_start", "execution_end", "tags"],
    "mitigation": ["name", "mitigation_id", "description", "system", "tags"],
    "detection": ["name", "detection_id", "description", "system", "log_sources", "tags"],
    "countermeasure": ["countermeasure_id", "name", "description", "tags"],
    "asset": ["name", "description", "tags"],
    "condition": ["description", "orientation", "pattern", "pattern_type", "pattern_version", "date", "tags"],
    "AND_operator": ["operator"],
    "OR_operator": ["operator"],
}
STANDARD_ANCHORS = {
    "0": "horizontal_anchor", "30": "horizontal_anchor", "60": "vertical_anchor",
    "90": "vertical_anchor", "120": "vertical_anchor", "150": "horizontal_anchor",
    "180": "horizontal_anchor", "210": "horizontal_anchor", "240": "vertical_anchor",
    "270": "vertical_anchor", "300": "vertical_anchor", "330": "horizontal_anchor",
}
CONDITION_ANCHORS = {
    "0": "horizontal_anchor", "30": "horizontal_anchor", "60": "vertical_anchor",
    "90": "vertical_anchor", "120": "vertical_anchor", "150": "horizontal_anchor",
    "180": "horizontal_anchor", "210": "horizontal_anchor", "330": "horizontal_anchor",
    "branch:True": "vertical_anchor", "branch:False": "vertical_anchor",
}
SCOPES = {"incident", "campaign", "threat-actor", "malware", "emulation-plan", "attack-tree", "other"}
TACTIC_RE = re.compile(r"^(TA\d{4}|ST\d{4})$")
TECHNIQUE_RE = re.compile(r"^(T\d{4}(\.\d{3})?|[A-Z]{2,4}-\d{4}(\.\d{2})?)$")


def assert_afb_conforms(afb):
    """Structural checks the Builder's importer relies on."""
    assert afb["schema"] == "attack_flow_v2"
    objects = afb["objects"]
    by_instance = {o["instance"]: o for o in objects}
    assert len(by_instance) == len(objects), "duplicate instance ids"

    flow = objects[0]
    assert flow["id"] == "flow"
    assert [k for k, _ in flow["properties"]] == FLOW_PROPERTIES
    props = dict(flow["properties"])
    assert props["scope"] in SCOPES
    assert set(props["ttp_frameworks"]) <= {"ENT", "MOB", "ICS", "ATL", "F3"}

    blocks = [o for o in objects if o["id"] in BLOCK_PROPERTIES]
    lines = [o for o in objects if o["id"] == "dynamic_line"]
    known = set(BLOCK_PROPERTIES) | {"flow", "dynamic_line", "generic_latch", "generic_handle",
                                     "horizontal_anchor", "vertical_anchor"}
    assert {o["id"] for o in objects} <= known
    assert set(flow["objects"]) == {o["instance"] for o in blocks + lines}

    latch_owner = {}
    for block in blocks:
        assert [k for k, _ in block["properties"]] == BLOCK_PROPERTIES[block["id"]], block["id"]
        expected = CONDITION_ANCHORS if block["id"] == "condition" else STANDARD_ANCHORS
        assert set(block["anchors"]) == set(expected), block["id"]
        for position, anchor_id in block["anchors"].items():
            anchor = by_instance[anchor_id]
            assert anchor["id"] == expected[position], (block["id"], position)
            for latch in anchor.get("latches", []):
                assert latch not in latch_owner
                latch_owner[latch] = block
        assert block["instance"] in afb["layout"]
        assert "_anchors_list" not in block

        if block["id"] == "action":
            ttp = dict(dict(block["properties"])["ttp"])
            assert ttp["technique"] and TECHNIQUE_RE.match(ttp["technique"]), ttp
            assert ttp["tactic"] is None or TACTIC_RE.match(ttp["tactic"]), ttp
        if block["id"] == "countermeasure":
            cm_id = dict(block["properties"])["countermeasure_id"]
            assert countermeasure(cm_id) is not None, cm_id

    for line in lines:
        assert by_instance[line["source"]]["id"] == "generic_latch"
        assert by_instance[line["target"]]["id"] == "generic_latch"
        assert line["source"] in latch_owner and line["target"] in latch_owner
        assert all(by_instance[h]["id"] == "generic_handle" for h in line["handles"])
    return blocks, lines, latch_owner


def edges(afb):
    blocks, lines, latch_owner = assert_afb_conforms(afb)
    return [(latch_owner[l["source"]], latch_owner[l["target"]]) for l in lines]


# --- GDAF scenarios --------------------------------------------------------

def _tech(tid, name, tactic, score=1.5):
    return ScoredTechnique(id=tid, name=name, tactics=[tactic], score=score, rationale="test")


def _scenario():
    hops = [
        AttackHop(asset_name="WebApp", asset_type="web-server",
                  techniques=[_tech("T1190", "Exploit Public-Facing Application", "initial-access"),
                              _tech("T1133", "External Remote Services", "initial-access", 1.2)],
                  dataflow_name="Internet to WebApp", protocol="HTTPS", is_encrypted=True,
                  is_authenticated=False, hop_score=2.0, hop_position="entry",
                  grants=["code-exec"]),
        AttackHop(asset_name="DB", asset_type="database",
                  techniques=[_tech("T1078", "Valid Accounts", "defense-evasion")],
                  dataflow_name="WebApp to DB", protocol="SQL", is_encrypted=False,
                  is_authenticated=True, hop_score=1.8, hop_position="target",
                  enablers=["T1552"]),
    ]
    return AttackScenario(
        scenario_id="GDAF-CONF0001", objective_id="obj", objective_name="Steal data",
        objective_description="", objective_business_impact="Breach",
        objective_mitre_final_tactic="exfiltration", actor_id="a1", actor_name="APT",
        actor_sophistication="high", entry_point="Internet", target_asset="DB",
        hops=hops, path_score=3.0, risk_level="HIGH", detection_coverage=0.1,
        unacceptable_risk=True, min_technique_score=1.0,
    )


def test_gdaf_afb_conforms_to_builder_v4():
    afb = AttackFlowBuilder([_scenario()], "Conf")._build_afb(_scenario())
    blocks, _, _ = assert_afb_conforms(afb)
    tactics = [dict(dict(b["properties"])["ttp"])["tactic"] for b in blocks if b["id"] == "action"]
    # Tactic slugs (initial-access) were exported before: the Builder needs IDs.
    assert "TA0001" in tactics and "TA0005" in tactics
    json.dumps(afb)


def test_gdaf_condition_continues_on_true_branch():
    afb = AttackFlowBuilder([_scenario()], "Conf")._build_afb(_scenario())
    assert any(src["id"] == "condition" for src, _ in edges(afb))
    conditions = [b for b in afb["objects"] if b["id"] == "condition"]
    assert conditions
    by_instance = {o["instance"]: o for o in afb["objects"]}
    true_anchor = by_instance[conditions[0]["anchors"]["branch:True"]]
    assert true_anchor["latches"], "the flow must continue from the condition's True branch"


def test_gdaf_afb_links_d3fend_countermeasures_to_actions():
    afb = AttackFlowBuilder([_scenario()], "Conf")._build_afb(_scenario())
    links = [(s, t) for s, t in edges(afb) if t["id"] == "countermeasure"]
    assert links, "each action should link to its D3FEND countermeasures"
    assert all(s["id"] == "action" for s, _ in links)
    t1190 = next(s for s, _ in links if dict(dict(s["properties"])["ttp"])["technique"] == "T1190")
    linked = {dict(t["properties"])["countermeasure_id"] for s, t in links if s is t1190}
    assert linked == {c["id"] for c in countermeasures_for("T1190", limit=2)}


def test_gdaf_countermeasures_can_be_disabled():
    afb = AttackFlowBuilder([_scenario()], "Conf", countermeasures_per_action=0)._build_afb(_scenario())
    assert not [o for o in afb["objects"] if o["id"] == "countermeasure"]
    assert_afb_conforms(afb)


def test_ics_technique_uses_ics_tactic_and_framework():
    scenario = _scenario()
    scenario.hops[1].techniques = [_tech("T0855", "Unauthorized Command Message", "impair-process-control")]
    afb = AttackFlowBuilder([scenario], "Conf")._build_afb(scenario)
    blocks, _, _ = assert_afb_conforms(afb)
    ttp = [dict(dict(b["properties"])["ttp"]) for b in blocks if b["id"] == "action"]
    assert {"tactic": "TA0106", "technique": "T0855"} in ttp
    assert dict(afb["objects"][0]["properties"])["ttp_frameworks"]["ICS"] is True


# --- STRIDE attack paths ---------------------------------------------------

def _threat(tid, name, tactic, stride, target, score):
    return {
        "description": f"A threat involving {name}", "stride_category": stride, "target": target,
        "severity": {"score": score, "level": "HIGH"},
        "mitre_techniques": [{"id": tid, "name": name, "tactics": [tactic]}],
    }


def test_stride_afb_conforms_to_builder_v4(tmp_path):
    threats = [
        _threat("T1566", "Phishing", "Initial Access", "Spoofing", "User", 6.0),
        _threat("T1078", "Valid Accounts", "Initial Access", "Spoofing", "Portal", 7.0),
        _threat("T1485", "Data Destruction", "Impact", "Tampering", "File System", 9.0),
    ]
    AttackFlowGenerator(threats, model_name="Conf").generate_and_save_flows(str(tmp_path))
    files = list((tmp_path / "afb").glob("*.afb"))
    assert files
    for path in files:
        afb = json.loads(path.read_text(encoding="utf-8"))
        blocks, _, _ = assert_afb_conforms(afb)
        assert any(b["id"] == "countermeasure" for b in blocks)
        for b in blocks:
            if b["id"] == "action":
                assert dict(dict(b["properties"])["ttp"])["tactic"] in {"TA0001", "TA0040"}


# --- STIX bundle -----------------------------------------------------------

REQUIRED = {
    "attack-flow": ["type", "spec_version", "name", "start_refs", "scope"],
    "attack-action": ["type", "spec_version", "name"],
    "attack-asset": ["type", "spec_version", "name"],
}
EXTENSION = "extension-definition--fb9c968a-745b-4ade-9b25-c324172197f4"


@pytest.fixture
def stix_bundle():
    tm = MagicMock()
    tm.tm.name = "Conf"
    threats = [
        {"description": "Brute force", "target": "Portal",
         "mitre_techniques": [{"id": "T1110", "tactics": ["Credential Access"],
                               "defend_mitigations": countermeasures_for("T1110", limit=5)}]},
        {"description": "No technique", "target": "Thing", "mitre_techniques": []},
    ]
    return StixGenerator(tm, threats).generate_stix_bundle()


def test_stix_attack_flow_objects_follow_schema(stix_bundle):
    ids = {o["id"] for o in stix_bundle["objects"]}
    for obj in stix_bundle["objects"]:
        for key in REQUIRED.get(obj["type"], []):
            assert key in obj, (obj["type"], key)
        if obj["type"] in REQUIRED:
            assert obj["extensions"][EXTENSION]["extension_type"] == "new-sdo"
            # The schema types these properties as strings: null is invalid.
            assert all(v is not None for v in obj.values()), obj
        if obj.get("created_by_ref"):
            assert obj["created_by_ref"] in ids
    action = next(o for o in stix_bundle["objects"] if o.get("name") == "Brute force")
    assert action["technique_id"] == "T1110" and action["tactic_id"] == "TA0006"


def test_stix_d3fend_courses_of_action(stix_bundle):
    coas = [o for o in stix_bundle["objects"] if o["type"] == "course-of-action"]
    assert len(coas) == 3
    for coa in coas:
        ref = coa["external_references"][0]
        assert ref["source_name"] == "mitre-d3fend" and ref["external_id"].startswith("D3-")
        assert ref["url"].startswith("https://d3fend.mitre.org/technique/d3f:")
    mitigates = [o for o in stix_bundle["objects"]
                 if o["type"] == "relationship" and o["relationship_type"] == "mitigates"]
    assert {r["source_ref"] for r in mitigates} == {c["id"] for c in coas}


# --- End to end on a bundled template --------------------------------------

def test_template_run_exports_conformant_flows_and_d3fend(tmp_path):
    """Full no-AI run on Advanced_Cloud_WebApp (GDAF context included)."""
    import subprocess
    import sys
    from pathlib import Path

    repo = Path(__file__).resolve().parent.parent
    model = repo / "threatModel_Template" / "Advanced_Cloud_WebApp" / "model.md"
    env = {**__import__("os").environ, "PYTHONPATH": str(repo)}
    proc = subprocess.run(
        [sys.executable, "-m", "threat_analysis", "--model-file", str(model),
         "--no-ai", "--no-rag", "--attack-flow"],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=600,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    run_dir = next((tmp_path / "output").iterdir())

    flows = list(run_dir.glob("afb/*.afb")) + list(run_dir.glob("gdaf/*/*.afb"))
    assert len(flows) >= 5
    countermeasures = 0
    for path in flows:
        blocks, _, _ = assert_afb_conforms(json.loads(path.read_text(encoding="utf-8")))
        countermeasures += sum(1 for b in blocks if b["id"] == "countermeasure")
    assert countermeasures > 0

    export = json.loads(next(run_dir.glob("mitre_analysis_*.json")).read_text(encoding="utf-8"))
    techniques = [m for t in export["threats"] for m in t.get("mitre_techniques") or []]
    assert techniques and all(m.get("defend_mitigations") for m in techniques)
    assert export.get("gdaf_d3fend_countermeasures")

    html = next(run_dir.glob("stride_mitre_report_*.html")).read_text(encoding="utf-8")
    assert "D3FEND countermeasures that counter a step of the most attack paths" in html
    assert "&amp;nbsp;" not in html
