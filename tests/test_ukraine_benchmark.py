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

"""ATT&CK for ICS support and the Ukraine 2015/2016/2022 benchmark (no LLM)."""

import json
import sys

import pytest

from threat_analysis.core.asset_technique_mapper import AssetTechniqueMapper
from threat_analysis.threat_rules import THREAT_RULES
from tooling.eval import ukraine_benchmark as bench

EXTERNAL = bench.REPO_ROOT / "threat_analysis" / "external_data"
CASES = ["ukraine_2015", "ukraine_2016", "ukraine_2022"]


def _campaign_uses(bundle: str, campaign_id: str) -> set:
    objects = json.loads((EXTERNAL / bundle).read_text(encoding="utf-8"))["objects"]
    ext_id = {
        o["id"]: r["external_id"]
        for o in objects
        for r in o.get("external_references", [])
        if r.get("source_name") in ("mitre-attack", "mitre-ics-attack") and "external_id" in r
    }
    campaign = next(k for k, v in ext_id.items() if v == campaign_id and k.startswith("campaign--"))
    return {
        ext_id[o["target_ref"]]
        for o in objects
        if o.get("type") == "relationship" and o.get("relationship_type") == "uses"
        and o.get("source_ref") == campaign and o["target_ref"].startswith("attack-pattern--")
        and not o.get("revoked") and o["target_ref"] in ext_id
    }


@pytest.mark.parametrize("case", CASES)
def test_ground_truth_matches_the_shipped_stix_campaign(case):
    truth = bench.load_ground_truth(bench.FIXTURES / case)
    assert set(truth["attack"]) == _campaign_uses("enterprise-attack.json", truth["campaign"])
    assert set(truth["ics"]) == _campaign_uses("ics-attack.json", truth["campaign"])
    model = bench.REPO_ROOT / truth["model"]
    assert model.exists() and model.parent.parent.name == "threatModel_Template"
    assert "Sources" in model.read_text(encoding="utf-8").split("##", 1)[0]


def test_split_ids_separates_ics_from_enterprise():
    ent, ics = bench.split_ids({"T0855", "T1078.003", "T1133"})
    assert ent == {"T1078", "T1133"}
    assert ics == {"T0855"}


def test_attack_cache_has_ics_techniques():
    records = json.loads((EXTERNAL / "attack_techniques.json").read_text(encoding="utf-8"))
    records = records if isinstance(records, list) else list(records.values())
    ics = [r for r in records if r.get("matrix") == "ics"]
    assert len(ics) > 70
    assert any(r.get("id") == "T0855" for r in ics)


def test_every_ics_id_in_the_rules_exists():
    known = {r.get("id") for r in _records()}
    ids = {i for rules in THREAT_RULES.values() for r in rules for t in r.get("threats", [])
           for i in t.get("attack_ids", [])
           if i.startswith("T0")}
    assert ids, "no OT rule carries an ATT&CK for ICS id"
    assert ids <= known


def _records():
    records = json.loads((EXTERNAL / "attack_techniques.json").read_text(encoding="utf-8"))
    return records if isinstance(records, list) else list(records.values())


@pytest.mark.parametrize("asset_type", ["rtu", "ied", "plc", "scada", "serial-gateway"])
def test_ot_assets_get_ics_and_enterprise_techniques(asset_type):
    techniques = AssetTechniqueMapper().get_techniques(asset_type, {"type": asset_type}, top_k=6)
    ids = [t.id for t in techniques]
    assert any(i.startswith("T0") for i in ids), ids
    assert any(not i.startswith("T0") for i in ids), ids


def test_it_assets_get_no_ics_techniques():
    ids = [t.id for t in AssetTechniqueMapper().get_techniques("web-server", {"type": "web-server"}, top_k=8)]
    assert not any(i.startswith("T0") for i in ids)


# Baseline of 2026-12-06 without LLM (Enterprise found, ICS found). Raise as rules land.
# 2026-12-07: Enterprise floors lowered from 8 and 5. The lost hits (T1070, T1562, T1098...) came
# from generic rules that fired on every server and actor, not from the OT model.
# 2026-12-08: raised with the domain controller rules.
FLOORS = {"ukraine_2015": (17, 20), "ukraine_2016": (15, 6), "ukraine_2022": (10, 5)}  # 2026-12-10: all found


@pytest.mark.parametrize("case", CASES)
def test_regression_floor(case, monkeypatch):
    monkeypatch.setattr(sys, "argv", [sys.argv[0]])
    result = bench.run_case(bench.FIXTURES / case, use_ai=False)
    ent_floor, ics_floor = FLOORS[case]
    assert result.attack_paths > 0
    assert len(result.enterprise.found) >= ent_floor
    assert len(result.ics.found) >= ics_floor
