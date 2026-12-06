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

"""GDAF path scoring: KEV/EPSS priors, hop probabilities, threat techniques."""

from types import SimpleNamespace as NS

from threat_analysis.core import exploit_priors as ep
from threat_analysis.core.gdaf_engine import GDAFEngine


def test_bundled_kev_marks_eternalblue():
    p, source = ep.cve_prior("cve-2017-0144")
    assert source == "KEV" and p >= ep.KEV_PRIOR
    assert ep.cve_prior("CVE-1999-99999") == (None, "")


def test_epss_wins_when_higher_than_kev(monkeypatch):
    monkeypatch.setattr(ep, "_priors", lambda: {
        "CVE-1": {"kev": {"ransomware": False}, "epss": 0.97},
        "CVE-2": {"epss": 0.02},
    })
    assert ep.cve_prior("CVE-1") == (0.97, "EPSS")
    best, kev = ep.node_prior(["CVE-2", "CVE-1"])
    assert best == 0.97 and kev == ["CVE-1"]


def _engine():
    return GDAFEngine.__new__(GDAFEngine)


def _t(score):
    return [NS(score=score)]


def test_missing_controls_raise_and_detection_lowers_probability():
    e = _engine()
    open_edge = {"is_authenticated": False, "is_encrypted": False}
    closed_edge = {"is_authenticated": True, "is_encrypted": True, "traversal_difficulty": "high"}
    p_open = e._hop_probability(_t(1.0), open_edge, {}, 0)
    p_closed = e._hop_probability(_t(1.0), closed_edge, {"detection_coverage": 1.0}, 0)
    assert p_open > 0.5 > p_closed >= e._P_MIN


def test_kev_cve_and_enablers_change_probability():
    e = _engine()
    edge = {"is_authenticated": True, "is_encrypted": True}
    base = e._hop_probability(_t(1.0), edge, {}, 0)
    with_kev = e._hop_probability(_t(1.0), edge, {"exploit_prior": 0.85}, 0)
    with_enablers = e._hop_probability(_t(1.0), edge, {}, 2)
    assert with_kev > base > with_enablers
    assert with_enablers == round(base * 0.8 ** 2, 3)
    assert e._hop_probability(_t(50), {}, {"exploit_prior": 1.0}, 0) <= e._P_MAX


def test_threat_techniques_are_collected_per_element_from_rules_and_ai():
    web = NS(name="Web", threats=[NS(source="AI", attack_ids=["T1190"])])
    flow = NS(name="Web to DB", threats=[])
    db = NS(name="DB", threats=[NS(source="pytm", attack_ids=["T9999"])])
    model = NS(
        threats_raw=[(NS(attack_ids=["T1213"]), db), (NS(attack_ids=["T1557"]), flow), (NS(), web)],
        actors=[], servers=[{"object": web}, {"object": db}], dataflows=[flow],
    )
    e = _engine()
    e._all_models = [model]
    got = e._threat_techniques()
    assert got == {"Web": {"T1190"}, "DB": {"T1213"}, "Web to DB": {"T1557"}}


def test_mapper_boosts_techniques_named_by_threats_on_the_element():
    from threat_analysis.core.asset_technique_mapper import AssetTechniqueMapper
    m = AssetTechniqueMapper()
    attrs = {"is_authenticated": True, "is_encrypted": True}
    plain = {t.id: t.score for t in m.get_techniques("database", attrs, "target", top_k=200)}
    boosted = {t.id: t for t in m.get_techniques("database", attrs, "target", top_k=200,
                                                   threat_techniques=["T1213.006"])}
    assert boosted["T1213"].score > plain["T1213"]
    assert "threat on element" in boosted["T1213"].rationale


def test_cooccurrence_lift_is_symmetric_family_level_and_neutral_when_unknown():
    from threat_analysis.core.technique_cooccurrence import affinity, lift
    assert lift("T1190", "T1505.003") == lift("T1505", "T1190") > 2
    assert lift("T1003.001", "T1003.006") == 1.0
    assert lift("T1190", "T9999") == 1.0
    assert affinity("T1505", []) == 0.0
    assert 0 < affinity("T1505", ["T1190"]) <= 1.0


def test_pick_lead_prefers_what_attackers_chain_after_the_path_so_far():
    from threat_analysis.core import technique_states as ts
    from threat_analysis.core.asset_technique_mapper import ScoredTechnique
    e = _engine()
    techs = [ScoredTechnique("T1059", "x", [], 1.05, ""), ScoredTechnique("T1505", "y", [], 1.0, "")]
    state = ts.AttackerState(nodes={"web": {"foothold"}})
    lead = e._pick_lead(techs, "web", state, set(), is_entry=False, path_techniques=[])[0][0]
    assert lead.id == "T1059"
    lead = e._pick_lead(techs, "web", state, set(), is_entry=False, path_techniques=["T1190"])[0][0]
    assert lead.id == "T1505"  # web shell after exploiting the public app


def test_pick_lead_spreads_leads_across_scenarios():
    from threat_analysis.core import technique_states as ts
    from threat_analysis.core.asset_technique_mapper import ScoredTechnique
    e = _engine()
    techs = [ScoredTechnique("T1190", "x", [], 1.1, ""), ScoredTechnique("T1210", "y", [], 1.0, "")]
    picks = [e._pick_lead(techs, "web", ts.start_state(None), set(), is_entry=True)[0][0].id
             for _ in range(6)]
    assert picks[0] == "T1190" and "T1210" in picks
