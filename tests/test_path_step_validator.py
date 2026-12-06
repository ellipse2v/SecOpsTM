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

"""LLM-proposed attack steps are validated by the engine before entering a path."""

import asyncio

from threat_analysis.core.asset_technique_mapper import ScoredTechnique
from threat_analysis.core.debate_engine import RedBlueDebateEngine
from threat_analysis.core.gdaf_engine import AttackHop, AttackScenario
from threat_analysis.core.path_step_validator import apply_accepted, validate_steps

VALID = ({"T1190", "T1505", "T1505.003", "T1078", "T1003", "T1003.001", "T1059"}, {"T1500"})


def _hop(name, lead, pos, asset_type="web_server"):
    return AttackHop(asset_name=name, asset_type=asset_type,
                     techniques=[ScoredTechnique(lead, lead, ["x"], 1.2, "")],
                     dataflow_name="f", protocol="https", is_encrypted=True,
                     is_authenticated=False, hop_score=1.0, hop_position=pos)


def _scenario():
    hops = [_hop("Web", "T1190", "entry"), _hop("DC", "T1059", "target", "domain_controller")]
    return AttackScenario("S", "o", "O", "", "", "", "a", "A", "high", "Internet", "DC",
                          hops, 3.0, "HIGH", 0.0, False)


def _check(proposals, candidates=None):
    cands = candidates or {"Web": {"T1505", "T1190"}, "DC": {"T1003", "T1078"}}
    return validate_steps(_scenario(), proposals, valid_ids=VALID,
                          candidates_for=lambda h: cands.get(h.asset_name, set()))


def test_valid_step_is_accepted_and_added_as_an_or_branch():
    sc = _scenario()
    verdicts = validate_steps(sc, [{"hop": "web", "technique": "t1505.003", "why": "web shell"}],
                              valid_ids=VALID, candidates_for=lambda h: {"T1505"})
    assert [(v.accepted, v.technique) for v in verdicts] == [(True, "T1505.003")]
    assert apply_accepted(sc, verdicts) == 1
    added = sc.hops[0].techniques[-1]
    assert added.id == "T1505.003" and "validated" in added.rationale
    assert sc.hops[0].techniques[0].id == "T1190"  # the lead is unchanged


def test_each_rule_rejects_with_its_reason():
    reasons = {v.technique or v.hop: v.reason for v in _check([
        {"hop": "Mail", "technique": "T1566"},
        {"hop": "Web", "technique": "T9999"},
        {"hop": "Web", "technique": "T1500"},
        {"hop": "Web", "technique": "T1190"},
        {"hop": "Web", "technique": "T1003.001"},
    ])}
    assert reasons["T1566"] == "hop not on this path"
    assert reasons["T9999"] == "not an ATT&CK technique ID"
    assert reasons["T1500"] == "revoked or deprecated technique"
    assert reasons["T1190"] == "already on this hop"
    assert reasons["T1003.001"] == "not plausible for a web_server"


def test_preconditions_are_replayed_along_the_path():
    v = _check([{"hop": "DC", "technique": "T1003.001"}, {"hop": "DC", "technique": "T1078"}])
    assert not v[0].accepted and v[0].reason == "needs admin not obtained earlier on the path"
    assert not v[1].accepted and "credentials" in v[1].reason


def test_debate_validates_red_proposals():
    red = {"viability_score": 0.75, "techniques_attempted": ["T1190"], "rationale": "r",
           "evidence": [], "proposed_steps": [
               {"hop": "WebServer", "technique": "T1505.003", "why": "web shell"},
               {"hop": "Nowhere", "technique": "T1078"}]}
    blue = {"viability_score": 0.75, "techniques_blocked": [], "detection_gaps": [],
            "rationale": "r", "evidence": []}

    class P:
        def __init__(self):
            self.q = [red, blue]

        async def generate_debate_turn(self, prompt, system_prompt, temperature=None):
            return self.q.pop(0) if self.q else {}

    hop = AttackHop("WebServer", "web_server",
                    [ScoredTechnique("T1190", "x", ["initial-access"], 1.5, "")],
                    "UserToWeb", "https", True, False, 1.8, "entry")
    sc = AttackScenario("GDAF-1", "o", "O", "", "", "", "a", "A", "high", "User", "WebServer",
                        [hop], 4.5, "CRITICAL", 0.2, True)
    results = asyncio.run(RedBlueDebateEngine(P(), config={"min_viability_threshold": 0.0,
                                                           "max_rounds": 1}).run([sc]))
    verdicts = {v.technique: v for v in results[0].step_verdicts}
    assert verdicts["T1078"].reason == "hop not on this path"
    assert verdicts["T1505.003"].accepted  # web shells fit a web server, foothold from T1190
    assert [t.id for t in sc.hops[0].techniques] == ["T1190", "T1505.003"]
