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

"""Controls that take techniques away (control_gates), infeasible paths, and the
remediation plan: the corrections that cut the most GDAF attack paths."""

import re
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import jinja2
import pytest
import yaml

from threat_analysis.core import technique_states as ts
from threat_analysis.core.asset_technique_mapper import AssetTechniqueMapper, ScoredTechnique
from threat_analysis.core.gdaf_engine import GDAFEngine
from threat_analysis.core.remediation import Fix, apply_fixes, candidate_fixes, plan


def _tech(tid, score=1.0):
    return ScoredTechnique(id=tid, name=tid, tactics=["x"], score=score, rationale="r")


# --- control gates --------------------------------------------------------------

def test_gates_use_the_exact_id_then_the_family():
    assert ts.gated_by("T1557") == ("encryption",)
    assert ts.gated_by("T1557.001") == ("encryption",)
    assert ts.gated_by("T1565.002") == ("encryption",)
    assert ts.gated_by("T1565.001") == ()  # T1565 itself is not gated
    assert ts.gated_by("T1190") == ()


def test_blocked_by_lists_only_the_controls_present():
    assert ts.blocked_by("T1110", {"mfa": True, "encryption": False}) == ["mfa"]
    assert ts.blocked_by("T1110", {"mfa": False}) == []
    assert ts.blocked_by("T1110", None) == []


def test_controls_change_how_the_attacker_gets_an_account():
    start = ts.start_state(None)
    assert ts.plan_enablers("T1078", "db", start, is_entry=False)[0] == ["T1110"]
    # MFA takes brute force away; clear traffic still gives AiTM.
    assert ts.plan_enablers("T1078", "db", start, is_entry=False,
                            controls={"mfa": True, "encryption": False})[0] == ["T1557"]
    # MFA and encryption: exploit the node, then read its stored secrets.
    assert ts.plan_enablers("T1078", "db", start, is_entry=False,
                            controls={"mfa": True, "encryption": True}) == (["T1210", "T1552"], [])


def test_pick_lead_skips_a_blocked_technique_and_flags_a_fully_blocked_hop():
    engine = GDAFEngine.__new__(GDAFEngine)
    state = ts.start_state(None)
    techs, _, unmet = engine._pick_lead(
        [_tech("T1557", 2.0), _tech("T1190", 1.0)], "web", state, set(), is_entry=True,
        controls={"encryption": True, "mfa": True})
    assert techs[0].id == "T1190" and unmet == []
    techs, enablers, unmet = engine._pick_lead(
        [_tech("T1557", 2.0)], "web", state, set(), is_entry=True,
        controls={"encryption": True, "mfa": True})
    assert techs[0].id == "T1557" and enablers == [] and unmet == ["blocked:encryption"]


def test_hop_controls_read_the_edge_and_the_node():
    assert GDAFEngine.hop_controls({"is_encrypted": True}, {"mfa_enabled": False}) == {
        "encryption": True, "mfa": False}
    assert GDAFEngine.hop_controls({}, {}) == {"encryption": False, "mfa": False}  # MFA never assumed


# --- engine on a small model ----------------------------------------------------

class _Flow:
    def __init__(self, src, dst, encrypted, authenticated):
        self.source = SimpleNamespace(name=src)
        self.sink = SimpleNamespace(name=dst)
        self.name = f"{src}To{dst}"
        self.protocol = "https"
        self.is_encrypted = encrypted
        self.is_authenticated = authenticated
        self.authentication = "credentials" if authenticated else "none"
        self.data = []
        self.bidirectional = False


def _server(name, stype):
    return {"name": name, "type": stype, "confidentiality": "critical", "integrity": "high",
            "availability": "high", "mfa_enabled": False, "encryption": "", "tags": [],
            "boundary": None, "internet_facing": False, "credentials_stored": False}


def _model(db_flow_encrypted=False):
    return SimpleNamespace(
        actors=[{"name": "External Attacker", "isTrusted": False, "boundary": None}],
        servers=[_server("Web", "web-server"), _server("DB", "database")],
        boundaries={},
        dataflows=[
            _Flow("External Attacker", "Web", encrypted=False, authenticated=False),
            _Flow("Web", "DB", encrypted=db_flow_encrypted, authenticated=True),
        ],
    )


def _context(tmp_path, acceptable=0.1):
    ctx = {
        "attack_objectives": [{"id": "o1", "name": "Steal the database", "target_asset_names": ["DB"],
                               "mitre_final_tactic": "collection"}],
        "threat_actors": [{"id": "a1", "name": "Crook", "sophistication": "high",
                           "objectives": ["o1"], "entry_preference": "internet-facing"}],
        "risk_criteria": {"max_hops": 4, "max_paths_per_objective": 3,
                          "acceptable_risk_score": acceptable},
    }
    path = tmp_path / "ctx.yaml"
    path.write_text(yaml.safe_dump(ctx), encoding="utf-8")
    return str(path)


def _only_aitm_on_db(*args, **kwargs):
    """Web: an exploit. DB: only AiTM, so encrypting the DB flow closes the path."""
    if kwargs.get("asset_type") == "database":
        return [_tech("T1557", 1.5)]
    return [_tech("T1190", 1.5)]


@pytest.fixture(autouse=True)
def _patch_mapper():
    GDAFEngine._scoring_config = None
    with patch.object(AssetTechniqueMapper, "get_techniques", side_effect=_only_aitm_on_db):
        yield
    GDAFEngine._scoring_config = None


def test_a_route_whose_only_technique_a_control_blocks_is_not_a_path(tmp_path):
    open_engine = GDAFEngine(_model(db_flow_encrypted=False), _context(tmp_path))
    assert [s.target_asset for s in open_engine.run()] == ["DB"]
    assert open_engine.infeasible_paths == 0

    closed_engine = GDAFEngine(_model(db_flow_encrypted=True), _context(tmp_path))
    assert closed_engine.run() == []
    assert closed_engine.infeasible_paths == 1


def test_candidates_skip_the_attackers_own_flow_and_apply_fixes_copies(tmp_path):
    engine = GDAFEngine(_model(), _context(tmp_path))
    scenarios = engine.run()
    graph = engine._graph
    fixes = candidate_fixes(scenarios, graph)
    assert Fix("encrypt", "WebToDB") in fixes
    assert all(f.target != "External AttackerToWeb" for f in fixes)  # adversary actor
    assert Fix("mfa", "DB") in fixes and Fix("detect", "Web") in fixes

    fixed = apply_fixes(graph, [Fix("encrypt", "WebToDB"), Fix("mfa", "DB")])
    assert fixed["Web"]["edges"][0]["is_encrypted"] is True
    assert fixed["DB"]["mfa_enabled"] is True
    assert graph["Web"]["edges"][0]["is_encrypted"] is False  # original untouched
    assert graph["DB"]["mfa_enabled"] is False


def test_plan_picks_the_fix_that_closes_the_path_and_verifies_it(tmp_path):
    engine = GDAFEngine(_model(), _context(tmp_path))
    scenarios = engine.run()
    usage_before = dict(engine._lead_usage)
    result = plan(engine, scenarios)

    assert result["basis"] == "unacceptable" and result["paths"] == 1
    first = result["fixes"][0]
    assert (first["kind"], first["target"], first["paths_cut"]) == ("encrypt", "WebToDB", 1)
    assert first["label"] == "Encrypt dataflow WebToDB"
    assert result["estimated_cut_share"] == 1.0
    verified = result["verified"]
    assert verified["paths_after"] == 0 and verified["cut_share"] == 1.0
    assert verified["objectives_closed"] == ["Steal the database"]
    # The plan leaves the engine as the real run left it.
    assert engine._lead_usage == usage_before
    assert engine.infeasible_paths == 0


def test_plan_falls_back_to_high_paths_then_all(tmp_path):
    engine = GDAFEngine(_model(), _context(tmp_path, acceptable=99.0))
    scenarios = engine.run()
    assert not any(s.unacceptable_risk for s in scenarios)
    engine._risk_thresholds = {"HIGH": 0.0}
    assert plan(engine, scenarios, verify=False)["basis"] == "high"
    engine._risk_thresholds = {"HIGH": 99.0}
    result = plan(engine, scenarios, verify=False)
    assert result["basis"] == "all" and result["threshold"] is None
    assert "verified" not in result
    # Only a hard cut counts without a threshold: encrypting still closes it.
    assert result["fixes"][0]["paths_cut"] == 1


def test_plan_of_nothing_is_empty():
    assert plan(SimpleNamespace(), []) == {}


# --- report -----------------------------------------------------------------------

_TEMPLATE = Path(__file__).resolve().parents[1] / "threat_analysis" / "templates" / "report_template.html"


def _render_box(rem):
    text = _TEMPLATE.read_text(encoding="utf-8")
    match = re.search(r"\{# REMEDIATION_BOX #\}(.*?)\{# /REMEDIATION_BOX #\}", text, re.S)
    assert match, "REMEDIATION_BOX markers not found in report_template.html"
    html = jinja2.Environment(autoescape=True).from_string(match.group(1)).render(gdaf_remediation=rem)
    return " ".join(html.split())


def test_report_box_leads_with_the_verified_share(tmp_path):
    engine = GDAFEngine(_model(), _context(tmp_path))
    html = _render_box(plan(engine, engine.run()))
    assert "The 1 correction that cut the most attack paths" in html
    assert "<strong>100%</strong> of the 1 attack path above your acceptable risk" in html
    assert "Encrypt dataflow WebToDB" in html
    assert "No longer reached: Steal the database" in html


def test_report_box_says_when_no_path_is_closed():
    rem = {"basis": "all", "paths": 3, "acceptable_risk_score": 5.0, "threshold": None,
           "estimated_cut_share": 0.0,
           "fixes": [{"label": "Raise detection on X to high", "paths_cut": 0, "new": 0}]}
    html = _render_box(rem)
    assert "No single correction closes one of the 3 attack paths outright" in html
    assert "lowers the risk of the paths through it" in html
    assert _render_box(None).strip() == ""
