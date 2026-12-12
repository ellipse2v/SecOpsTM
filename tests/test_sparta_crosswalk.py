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


"""SPARTA view of GDAF attack paths in space systems (threat_analysis/core/sparta_crosswalk.py)."""

from threat_analysis.core import sparta_crosswalk as cw
from threat_analysis.core.asset_technique_mapper import ScoredTechnique
from threat_analysis.core.gdaf_engine import AttackHop, AttackScenario


def _tech(tid, score=1.5):
    return ScoredTechnique(id=tid, name=tid, tactics=[], score=score, rationale="ranked")


def _hop(name, atype, techs, encrypted=False, authenticated=False, enablers=None):
    return AttackHop(asset_name=name, asset_type=atype, techniques=[_tech(t) for t in techs],
                     dataflow_name="", protocol="", is_encrypted=encrypted,
                     is_authenticated=authenticated, hop_score=1.0, hop_position="intermediate",
                     enablers=list(enablers or []))


def _scenario(hops, target, final_tactic="impact"):
    return AttackScenario(
        scenario_id="GDAF-T", objective_id="o", objective_name="o", objective_description="",
        objective_business_impact="", objective_mitre_final_tactic=final_tactic,
        actor_id="a", actor_name="a", actor_sophistication="advanced", entry_point="Attacker",
        target_asset=target, hops=hops, path_score=1.0, risk_level="HIGH",
        detection_coverage=0.0, unacceptable_risk=True)


def _node(kind, atype, edges=(), trusted=True):
    return {"kind": kind, "type": atype, "is_trusted": trusted, "edges": list(edges)}


def _edge(target, authenticated=False):
    return {"target": target, "is_authenticated": authenticated}


def _space_graph(uplink_encrypted=False, user_actor=False):
    graph = {
        "Attacker": _node("actor", "actor", [_edge("Portal")], trusted=False),
        "Portal": _node("server", "web-server", [_edge("Command")]),
        "Command": _node("server", "server", [_edge("GS")]),
        "GS": _node("server", "ground-station", [_edge("Sat", authenticated=uplink_encrypted)]),
        "Sat": _node("server", "leo-satellite", [_edge("OBC")]),
        "OBC": _node("server", "onboard-computer"),
    }
    if user_actor:
        graph["Customer"] = _node("actor", "actor", [_edge("Portal", authenticated=True)], trusted=False)
    return graph


def _ids(hop):
    return [t.id for t in hop.techniques]


def _added(hop):
    return [t.id for t in hop.techniques if t.rationale.startswith("SPARTA view")]


def test_crosswalk_prefers_subtechnique_then_family():
    assert cw.crosswalk_attack("T1078.003") == ["PER-0005", "DE-0011", "LM-0007"]
    assert cw.crosswalk_attack("T1195.002") == ["IA-0001.02"]
    assert cw.crosswalk_attack("T1195") == ["IA-0001"]
    assert cw.crosswalk_attack("T1059") == []
    assert cw.execution_impact("EX-0012.12") == ["IMP-0014"]
    assert cw.execution_impact("EX-0012.08") == ["IMP-0009"]


def test_every_crosswalk_target_is_a_current_sparta_technique():
    index = cw.sparta_index()
    data = cw.load_crosswalk()
    targets = [s for table in ("attack_to_sparta", "execution_to_impact") for v in data[table].values() for s in v]
    targets += [s for v in data["context_rules"].values() for s in v]
    assert targets
    for sid in targets:
        assert sid in index, sid
        assert not index[sid]["name"].startswith("[DEPRECATED]"), sid


def test_no_sparta_view_without_space_segment():
    graph = {"Attacker": _node("actor", "actor", [_edge("Web")], trusted=False),
             "Web": _node("server", "web-server", [_edge("DB")]),
             "DB": _node("server", "database")}
    sc = _scenario([_hop("Web", "web-server", ["T1078"]), _hop("DB", "database", ["T1485"])], "DB")
    assert cw.annotate_scenarios([sc], graph) == 0
    assert _ids(sc.hops[0]) == ["T1078"]


def test_path_away_from_the_mission_is_left_alone():
    graph = _space_graph()
    sc = _scenario([_hop("Portal", "web-server", ["T1078"])], "Portal")
    assert cw.annotate_scenarios([sc], graph) == 0


def test_ground_hops_get_crosswalk_and_ground_station_gets_ttc_access():
    graph = _space_graph()
    sc = _scenario([
        _hop("Portal", "web-server", ["T1190", "T1059", "T1556"], enablers=["T1078"]),
        _hop("GS", "ground-station", ["IA-0007"], authenticated=True),
        _hop("Sat", "leo-satellite", ["EX-0010.02"]),
    ], "Sat")
    cw.annotate_scenarios([sc], graph)
    portal, gs, sat = sc.hops
    assert {"EX-0003", "PER-0005", "DE-0011", "LM-0007"} <= set(_added(portal))
    assert _ids(portal)[:3] == ["T1190", "T1059", "T1556"]  # ranked techniques untouched
    assert "RD-0002.01" in _added(gs)
    assert {"REC-0005.04", "IA-0008.01"} <= set(_added(sat))   # unauthenticated uplink
    assert "EX-0006" not in _ids(sat)
    assert "IMP-0012" in _added(sat)                          # wiper -> software manipulation
    added = [t for t in portal.techniques if t.id == "PER-0005"][0]
    assert added.score == 1.5 and added.tactics == ["ST0005"]


def test_encrypted_authenticated_uplink_needs_encryption_bypass_not_rogue_station():
    graph = _space_graph(uplink_encrypted=True)
    sc = _scenario([
        _hop("GS", "ground-station", ["IA-0007"]),
        _hop("Sat", "leo-satellite", ["EX-0001.01"], encrypted=True, authenticated=True),
        _hop("OBC", "onboard-computer", ["LM-0002", "EX-0009.01"]),
    ], "OBC")
    cw.annotate_scenarios([sc], graph)
    gs, sat, obc = sc.hops
    assert "EX-0006" in _added(sat)
    assert "IA-0008.01" not in _ids(sat)
    assert "EX-0012.03" in _added(obc)
    # One impact effect, from the best-ranked technique that has one (LM-0002 has none)
    assert [t for t in _added(obc) if t.startswith("IMP-")] == ["IMP-0008"]
    assert "IMP-0011" not in _ids(sat)  # impact goes on the last space hop only
    # The target is a space element: reconnaissance of commanding and fault management
    assert {"REC-0003.02", "REC-0001.09"} <= set(_added(gs))


def test_no_impact_or_fault_management_recon_without_impact_objective():
    graph = _space_graph()
    sc = _scenario([_hop("GS", "ground-station", ["IA-0007"]),
                    _hop("Sat", "leo-satellite", ["EX-0010.02"])], "Sat", final_tactic="exfiltration")
    cw.annotate_scenarios([sc], graph)
    assert not [t for t in _ids(sc.hops[1]) if t.startswith("IMP-")]
    assert "REC-0003.02" in _ids(sc.hops[0])
    assert "REC-0001.09" not in _ids(sc.hops[0])


def test_user_segment_entry_needs_authenticated_external_users():
    sc = _scenario([_hop("Portal", "web-server", ["T1190"]), _hop("GS", "ground-station", ["IA-0007"])], "GS")
    cw.annotate_scenarios([sc], _space_graph())
    assert "IA-0009.03" not in _ids(sc.hops[0])
    sc = _scenario([_hop("Portal", "web-server", ["T1190"]), _hop("GS", "ground-station", ["IA-0007"])], "GS")
    cw.annotate_scenarios([sc], _space_graph(user_actor=True))
    assert "IA-0009.03" in _added(sc.hops[0])


def test_annotation_is_idempotent():
    graph = _space_graph()
    sc = _scenario([_hop("Portal", "web-server", ["T1078"]), _hop("GS", "ground-station", ["IA-0007"])], "GS")
    cw.annotate_scenarios([sc], graph)
    first = _ids(sc.hops[0]) + _ids(sc.hops[1])
    assert cw.annotate_scenarios([sc], graph) == 0
    assert _ids(sc.hops[0]) + _ids(sc.hops[1]) == first
