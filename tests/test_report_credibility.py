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

"""What the reports claim: scores, CAPEC links, countermeasures and completeness."""

from types import SimpleNamespace

import pytest

from threat_analysis.core.attack_id_validator import AttackIdValidator
from threat_analysis.core.d3fend_mapping import known_countermeasure_ids
from threat_analysis.core.mitre_mapping_module import MitreMapping
from threat_analysis.core.model_completeness import score_model
from threat_analysis.core.models_module import ThreatModel
from threat_analysis.generation.report_scoring import score_threat
from threat_analysis.severity_calculator_module import SeverityCalculator
from threat_analysis.threat_rules import THREAT_RULES

ALL_THREATS = [t for rules in THREAT_RULES.values() for rule in rules for t in rule["threats"]]


@pytest.fixture(scope="module")
def mapping():
    return MitreMapping()


def _score(mapping, implemented=()):
    return score_threat(
        mitre_mapping=mapping, cve_service=SimpleNamespace(get_cves_for_equipment=lambda name: []),
        severity_calculator=SeverityCalculator(markdown_content=""),
        description="Password spraying", stride_category="Spoofing", capec_ids=[], attack_ids=["T1110"],
        source="pytm", target_name="Login", cve_lookup_names=["Login"], network_exposure_subject=None,
        vex_loader=None, bom_loader=None, impact=4, likelihood=4, implemented_mitigations=implemented,
    )


def test_only_a_measure_in_place_lowers_the_score(mapping):
    nothing, unrelated, in_place = _score(mapping), _score(mapping, {"M9999"}), _score(mapping, {"M1032"})
    assert nothing["mitre_techniques"][0]["defend_mitigations"], "D3FEND knows countermeasures"
    assert not nothing["risk_signals"]["d3fend_mitigations"]
    assert unrelated["severity"]["score"] == nothing["severity"]["score"]
    assert in_place["severity"]["score"] == pytest.approx(nothing["severity"]["score"] - 0.5)


def test_every_rule_states_measures():
    missing = [t["description"] for t in ALL_THREATS if not t.get("mitigations")]
    assert not missing


def test_threat_that_names_its_techniques_gets_no_guessed_capec(mapping):
    result = mapping.map_threat_to_mitre({
        "description": "Counterfeit satellite navigation signals give the receiver a false position",
        "stride_category": "Spoofing", "attack_ids": ["T0856"], "capec_ids": [],
    })
    assert result["capecs"] == []
    assert [t["id"] for t in result["techniques"]] == ["T0856"]


def test_ics_technique_has_attack_for_ics_mitigations_only(mapping):
    technique = mapping._technique_details("T0860")
    assert "Communication Authenticity" in [m["name"] for m in technique["mitre_mitigations"]]
    assert technique["defend_mitigations"] == []


def test_validator_knows_the_d3fend_ids_the_reports_use():
    AttackIdValidator._reset_cache()
    assert known_countermeasure_ids() <= AttackIdValidator._load_d3fend_index()


def test_completeness_rewards_an_answer_not_a_secure_system():
    tm = ThreatModel("m")
    tm.add_boundary("b", color="red")
    tm.add_server("a", "b")
    tm.add_server("c", "b")
    a, c = tm.get_element_by_name("a"), tm.get_element_by_name("c")
    tm.add_dataflow(a, c, "stated", protocol="VHF", is_encrypted=False, is_authenticated=False)
    tm.add_dataflow(a, c, "silent", protocol="VHF")
    checks = {x.id: x for x in score_model(tm).checks}
    assert checks["dataflows_encrypted"].passed == 1
    assert checks["dataflows_authenticated"].passed == 1
