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

"""Attacker state on attack paths, Attack Flow enabler/condition nodes, and
second-order (chained) threats."""

from types import SimpleNamespace

from threat_analysis.core import technique_states as ts
from threat_analysis.core.asset_technique_mapper import ScoredTechnique
from threat_analysis.core.gdaf_engine import AttackHop, AttackScenario, GDAFEngine
from threat_analysis.core.second_order_threats import CHAINED_PREFIX, second_order_threats
from threat_analysis.generation.attack_flow_builder import AttackFlowBuilder
from tooling.eval._common import freeze, thaw


def _tech(tid, score=1.0):
    return ScoredTechnique(id=tid, name=tid, tactics=["x"], score=score, rationale="r")


def _hop(name, techs, **kw):
    return AttackHop(asset_name=name, asset_type="server", techniques=techs,
                     dataflow_name="f", protocol="https", is_encrypted=True,
                     is_authenticated=True, hop_score=1.0, hop_position="intermediate", **kw)


# --- technique table ------------------------------------------------------------

def test_sub_technique_falls_back_to_family_and_unknown_is_neutral():
    assert ts.effects("T1003.001") == ts.effects("T1003")
    assert ts.effects("T1003.006") != ts.effects("T1003")  # DCSync has its own entry
    assert ts.effects("T9999") == ([], [])


def test_every_enabler_grants_the_state_it_is_listed_for():
    _, enablers, _ = ts._table()
    for state, techs in enablers.items():
        for t in techs:
            assert state in ts.grants(t), (state, t)


def test_foothold_is_per_node_and_credentials_carry_over():
    s = ts.AttackerState()
    s.gain("T1190", "web")
    s.gain("T1110", "web")
    assert s.has("foothold", "web") and not s.has("foothold", "db")
    assert s.has("credentials", "db")


def test_valid_accounts_needs_an_account_first():
    enablers, unmet = ts.plan_enablers("T1078", "db", ts.start_state(None), is_entry=False)
    assert enablers == ["T1110"] and unmet == []


def test_internal_actor_starts_with_credentials():
    enablers, _ = ts.plan_enablers("T1078", "db", ts.start_state("internal"), is_entry=False)
    assert enablers == []


def test_credential_dumping_chains_foothold_then_admin_without_public_exploit_inside():
    enablers, unmet = ts.plan_enablers("T1003.001", "dc", ts.start_state(None), is_entry=False)
    assert enablers == ["T1210", "T1068"] and unmet == []
    with_account = ts.start_state("internal")
    assert ts.plan_enablers("T1003.001", "dc", with_account, is_entry=False)[0] == ["T1078", "T1068"]


def test_hop_candidates_are_preferred_enablers():
    enablers, _ = ts.plan_enablers("T1048", "db", ts.start_state(None), is_entry=False,
                                   preferred=["T1213"])
    assert enablers == ["T1110", "T1213"]


def test_replay_counts_leads_without_their_preconditions():
    bare = [_hop("db", [_tech("T1078")])]
    assert ts.replay_unmet(bare) == (1, 1)
    enabled = [_hop("db", [_tech("T1078")], enablers=["T1110"])]
    assert ts.replay_unmet(enabled) == (0, 1)


# --- GDAF lead choice -------------------------------------------------------------

def test_pick_lead_prefers_a_technique_usable_now_and_avoids_repeats():
    engine = GDAFEngine.__new__(GDAFEngine)
    state = ts.start_state(None)
    # T1078 scores a bit higher but needs an account; T1190 needs nothing.
    techs, enablers, unmet = engine._pick_lead(
        [_tech("T1078", 1.1), _tech("T1190", 1.0)], "web", state, set(), is_entry=True)
    assert techs[0].id == "T1190" and enablers == [] and unmet == []
    techs, _, _ = engine._pick_lead(
        [_tech("T1190", 1.2), _tech("T1210", 1.0)], "app", state, {"T1190"}, is_entry=False)
    assert techs[0].id == "T1210"


def test_freeze_thaw_keeps_state_fields():
    hop = _hop("db", [_tech("T1078")], enablers=["T1110"], grants=["credentials", "foothold"])
    sc = AttackScenario("S", "o", "O", "", "", "", "a", "A", "high", "in", "db", [hop],
                        2.0, "HIGH", 0.0, False, actor_entry_preference="internal")
    back = thaw(freeze([sc]))[0]
    assert back.hops[0].enablers == ["T1110"]
    assert back.hops[0].grants == ["credentials", "foothold"]
    assert back.actor_entry_preference == "internal"


# --- Attack Flow ------------------------------------------------------------------

def test_afb_shows_enablers_in_sequence_and_a_condition_after_the_hop():
    hop = _hop("db", [_tech("T1078")], enablers=["T1110"], grants=["foothold"])
    sc = AttackScenario("S", "o", "O", "", "", "", "a", "A", "high", "in", "db", [hop],
                        2.0, "HIGH", 0.0, False)
    afb = AttackFlowBuilder([], "M")._build_afb(sc)
    objs = afb["objects"]
    actions = [o for o in objs if o.get("id") == "action"]
    techniques = [dict(dict(a["properties"])["ttp"])["technique"] for a in actions]
    assert techniques == ["T1110", "T1078"]
    conditions = [o for o in objs if o.get("id") == "condition"]
    assert len(conditions) == 1
    assert "foothold" in dict(conditions[0]["properties"])["description"]
    assert conditions[0]["instance"] in objs[0]["objects"]  # drawn in the flow


def test_afb_without_state_fields_is_unchanged():
    sc = AttackScenario("S", "o", "O", "", "", "", "a", "A", "high", "in", "db",
                        [_hop("db", [_tech("T1190")])], 2.0, "HIGH", 0.0, False)
    objs = AttackFlowBuilder([], "M")._build_afb(sc)["objects"]
    assert not [o for o in objs if o.get("id") == "condition"]


# --- second-order threats ---------------------------------------------------------

def _flow(name, src, dst, auth=True):
    return SimpleNamespace(name=name, source=SimpleNamespace(name=src),
                           sink=SimpleNamespace(name=dst), auth=auth)


def _chained(threats, flows, servers=("DC", "Jump", "Web", "DB")):
    return second_order_threats(threats, [{"name": s} for s in servers], flows,
                                lambda f: f.auth)


def test_stolen_credentials_chain_to_servers_the_host_authenticates_to():
    threats = [{"component": "DC", "description": "Kerberoasting on DC.",
                "stride_category": "Information Disclosure", "attack_ids": ["T1558.003"],
                "impact": 5, "likelihood": 4}]
    out = _chained(threats, [_flow("DC to Jump", "DC", "Jump"),
                             _flow("DC to Jump again", "DC", "Jump"),
                             _flow("DC to Web", "DC", "Web", auth=False)])
    assert len(out) == 1
    t = out[0]
    assert t["component"] == "Jump" and t["stride_category"] == "Spoofing"
    assert t["attack_ids"] == ["T1078"] and t["description"].startswith(CHAINED_PREFIX)
    assert t["likelihood"] == 3


def test_generic_unsecured_credentials_does_not_start_a_chain():
    threats = [{"component": "Web", "description": "Insecure configuration.",
                "stride_category": "Information Disclosure", "attack_ids": ["T1552.001"]}]
    assert _chained(threats, [_flow("Web to DB", "Web", "DB")]) == []


def test_interception_adds_tampering_unless_already_there():
    sniff = {"component": "Web to DB", "description": "Interception on Web to DB.",
             "stride_category": "Information Disclosure", "attack_ids": ["T1557"]}
    out = _chained([sniff], [_flow("Web to DB", "Web", "DB")])
    assert [(t["component"], t["stride_category"], t["attack_ids"]) for t in out] == [
        ("Web to DB", "Tampering", ["T1565.002"])]
    tamper = {"component": "Web to DB", "description": "x", "stride_category": "Tampering"}
    assert _chained([sniff, tamper], [_flow("Web to DB", "Web", "DB")]) == []


def test_unauthenticated_spoofing_rule_is_not_an_interception():
    spoof = {"component": "Web to DB", "description": "Spoofing due to lack of auth.",
             "stride_category": "Spoofing", "attack_ids": ["T1557"]}
    assert _chained([spoof], [_flow("Web to DB", "Web", "DB")]) == []
