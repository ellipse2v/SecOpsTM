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

"""CVE → ATT&CK through MITRE CTID's expert mappings instead of the CVE→CAPEC overlap.

Bonhomme & Dulaunoy (2026, https://arxiv.org/abs/2607.25572) found the CWE/CAPEC to
ATT&CK chain too noisy; CTID's KEV and CVE mappings are their reference set.
"""

import json
from unittest.mock import MagicMock

from threat_analysis.core.asset_technique_mapper import AssetTechniqueMapper
from threat_analysis.core.cve_service import (
    CVEService, ctid_attack_mapping, cve_supports_techniques,
)
from threat_analysis.generation.report_scoring import score_threat
from tooling import build_cve_attack_mapping as builder

from tests.test_gdaf_engine import MockDataflow, MockThreatModel, make_actor, make_server
from threat_analysis.core.gdaf_engine import GDAFEngine


def test_builder_merges_kev_json_and_csv():
    kev = json.dumps({"mapping_objects": [
        {"capability_id": "CVE-2021-44228", "mapping_type": "exploitation_technique", "attack_object_id": "T1190"},
        {"capability_id": "CVE-2021-44228", "mapping_type": "secondary_impact", "attack_object_id": "T1486"},
        {"capability_id": "CVE-2000-0001", "mapping_type": "non_mappable", "attack_object_id": None},
    ]})
    csv_text = (
        "CVE ID,Primary Impact,Secondary Impact,Exploitation Technique,Uncategorized,Phase\n"
        "CVE-2019-15976,T1068,T1059,T1190; T1078,,Phase 2\n"
        "CVE-2019-3791,,,,,Phase 2\n"
    )
    out = builder.build(kev, csv_text)
    assert out["CVE-2021-44228"] == {"exploitation_technique": ["T1190"], "secondary_impact": ["T1486"]}
    assert out["CVE-2019-15976"]["exploitation_technique"] == ["T1078", "T1190"]
    assert "CVE-2019-3791" not in out and "CVE-2000-0001" not in out


def test_committed_mapping_has_known_entries():
    mapping = ctid_attack_mapping()
    assert len(mapping) > 700
    assert "T1190" in mapping["CVE-2021-44228"]["exploitation_technique"]
    cve = CVEService.__new__(CVEService)
    assert cve.get_attack_mapping_for_cve("cve-2021-44228") == mapping["CVE-2021-44228"]
    assert cve.get_attack_mapping_for_cve("CVE-1999-0000") == {}


def test_support_is_family_level_except_secondary_impacts():
    m = {"exploitation_technique": ["T1190"], "primary_impact": ["T1003"],
         "secondary_impact": ["T1486"]}
    assert cve_supports_techniques(m, {"T1190"})
    assert cve_supports_techniques(m, {"T1003.006"})
    assert cve_supports_techniques(m, {"T1486"})
    assert not cve_supports_techniques(m, {"T1486.001", "T1059"})


def _score(cve_service, techniques, capecs):
    mitre = MagicMock()
    mitre.map_threat_to_mitre.return_value = {
        "techniques": [{"id": t} for t in techniques],
        "capecs": [{"capec_id": c} for c in capecs],
    }
    severity = MagicMock()
    severity.get_severity_info.return_value = {"level": "HIGH", "score": 7.0}
    return score_threat(
        mitre_mapping=mitre, cve_service=cve_service, severity_calculator=severity,
        description="x", stride_category="Tampering", capec_ids=[], source="pytm",
        target_name="Web", cve_lookup_names=["Web"], network_exposure_subject=None,
        vex_loader=None, bom_loader=None,
    )


def _cve_service(cves, ctid, capecs):
    svc = MagicMock()
    svc.get_cves_for_equipment.return_value = cves
    svc.get_attack_mapping_for_cve.side_effect = lambda c: ctid.get(c, {})
    svc.get_capecs_for_cve.side_effect = lambda c: capecs.get(c, [])
    svc.get_cwes_for_cve.return_value = []
    return svc


def test_mapped_cve_matches_on_techniques_not_capecs():
    svc = _cve_service(["CVE-1"], {"CVE-1": {"exploitation_technique": ["T1190"]}},
                       {"CVE-1": ["CAPEC-1"]})
    assert _score(svc, ["T1190"], [])["cve"] == ["CVE-1"]
    # same CAPEC, wrong technique: the CTID mapping says this CVE is not that threat
    assert _score(svc, ["T1040"], ["CAPEC-1"])["cve"] == []


def test_unmapped_cve_falls_back_to_capec_overlap():
    svc = _cve_service(["CVE-2"], {}, {"CVE-2": ["CAPEC-1"]})
    assert _score(svc, ["T1040"], ["CAPEC-1"])["cve"] == ["CVE-2"]
    assert _score(svc, ["T1040"], ["CAPEC-9"])["cve"] == []


def test_mapper_boosts_techniques_of_known_cves():
    mapper = AssetTechniqueMapper()
    base = mapper.get_techniques("web-server", {}, hop_position="target", top_k=50)
    boosted = mapper.get_techniques("web-server", {}, hop_position="target", top_k=50,
                                    cve_techniques=["T1505.003"])
    score = {t.id: t.score for t in base}
    after = {t.id: t for t in boosted}
    assert after["T1505.003"].score > score.get("T1505.003", 0)
    assert "known CVE" in after["T1505.003"].rationale


def test_gdaf_node_carries_ctid_techniques_of_its_bom_cves():
    model = MockThreatModel(actors=[make_actor("Attacker")], servers=[make_server("Web Server")],
                            dataflows=[MockDataflow("Attacker", "Web Server")])
    engine = GDAFEngine(model)
    engine._bom = {"Web Server": {"known_cves": ["CVE-2021-44228", "CVE-1999-0000"]}}
    node = engine._build_graph()["Web Server"]
    assert node["cve_count"] == 2
    assert "T1190" in node["cve_techniques"]
