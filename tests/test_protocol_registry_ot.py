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

"""Checks the OT protocol entries of protocols_community.yaml against ATT&CK for ICS."""

import json
import re
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from threat_analysis.core.asset_technique_mapper import AssetTechniqueMapper

ROOT = Path(__file__).resolve().parent.parent / "threat_analysis"
REGISTRY = ROOT / "config" / "protocols_community.yaml"
ICS_ATTACK = ROOT / "external_data" / "ics-attack.json"
OT_PROTOCOLS = ["modbus", "dnp3", "iec-104", "iec-101", "iec-61850", "opc-da", "opc-ua", "s7comm"]


@pytest.fixture(scope="module")
def protocols():
    return yaml.safe_load(REGISTRY.read_text(encoding="utf-8"))["protocols"]


@pytest.fixture(scope="module")
def ics_ids():
    """Active (not revoked, not deprecated) ATT&CK for ICS technique ids."""
    bundle = json.loads(ICS_ATTACK.read_text(encoding="utf-8"))
    ids = set()
    for obj in bundle["objects"]:
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                ids.add(ref["external_id"])
    return ids


@pytest.mark.parametrize("name", OT_PROTOCOLS)
def test_ot_protocol_entry_is_well_formed(protocols, name):
    assert name in protocols, f"protocol {name!r} missing from registry"
    entry = protocols[name]
    assert entry["tactic_boost"], f"{name}: tactic_boost must not be empty"
    for tactic in entry["tactic_boost"]:
        assert re.fullmatch(r"[a-z]+(-[a-z]+)*", tactic), f"{name}: tactic {tactic!r} not kebab-case"
    for tech in entry["key_techniques"]:
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", tech), f"{name}: technique {tech!r} malformed"
    assert entry["ics_key_techniques"], f"{name}: ics_key_techniques must not be empty"


@pytest.mark.parametrize("name", OT_PROTOCOLS)
def test_ot_protocol_ics_techniques_exist(protocols, ics_ids, name):
    unknown = [t for t in protocols[name]["ics_key_techniques"] if t not in ics_ids]
    assert unknown == [], f"{name}: not active ATT&CK for ICS techniques: {unknown}"


@pytest.mark.parametrize("svc,expected", [("OPC-UA", "T0861"), ("opc-ua", "T0801"), ("S7comm", "T0843"), ("s7comm", "T0858")])
def test_ot_protocol_boosts_ics_technique_on_plc(protocols, svc, expected):
    """A dataflow protocol="OPC-UA" or "S7comm" to a PLC boosts the protocol's ICS techniques."""
    with patch.object(AssetTechniqueMapper, "_load_protocols", return_value=protocols):
        result = AssetTechniqueMapper().get_techniques("plc", {}, top_k=200, services={svc})
    boosted = {t.id for t in result if "key-tech: OT protocol" in t.rationale}
    assert expected in boosted, f"{svc}: {expected} not boosted, got {sorted(boosted)}"
