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

"""GDAF paths that steal credentials on a user's device, and the EBIOS RM treatment plan.

Both come from the 2026-12-14 retrospective on the 2015 Ukrainian grid attack: GDAF only
entered the VPN "with valid accounts" from outside, and the treatment plan proposed
System Call Filtering on the VPN instead of multi-factor authentication.
"""

from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from threat_analysis.core.asset_technique_mapper import AssetTechniqueMapper, ScoredTechnique
from threat_analysis.core.ebios_rm import (
    _countermeasures,
    build_ebios_rm,
    threat_index,
    threat_measures,
    treatment_priorities,
)
from threat_analysis.core.gdaf_engine import AttackHop, AttackScenario, GDAFEngine, needs_credentials

REPO = Path(__file__).resolve().parents[1]


# ── GDAF: credentials stolen on the way ──────────────────────────────────────

class Flow:
    def __init__(self, src, dst, authenticated=False, protocol="https"):
        self.source = SimpleNamespace(name=src)
        self.sink = SimpleNamespace(name=dst)
        self.name = f"{src}->{dst}"
        self.protocol = protocol
        self.is_encrypted = True
        self.is_authenticated = authenticated
        self.authentication = "credentials" if authenticated else "none"
        self.data = []
        self.bidirectional = False


def utility_model():
    """Attacker mails a workstation; the employee logs in to the VPN from elsewhere."""
    corp = SimpleNamespace(name="Corp", isTrusted=True)
    net = SimpleNamespace(name="Internet", isTrusted=False)
    servers = [
        {"name": "Mail", "type": "mail-server", "boundary": corp},
        {"name": "Workstation", "type": "workstation", "boundary": corp},
        {"name": "VPN", "type": "vpn-gateway", "boundary": corp},
        {"name": "SCADA", "type": "scada", "boundary": corp, "availability": "high"},
    ]
    actors = [{"name": "Attacker", "isTrusted": False, "boundary": net},
              {"name": "Employee", "isTrusted": True, "boundary": corp}]
    flows = [Flow("Attacker", "Mail"), Flow("Mail", "Workstation", True),
             Flow("Employee", "Workstation", True), Flow("Employee", "VPN", True),
             Flow("Attacker", "VPN"), Flow("VPN", "SCADA", True)]
    return SimpleNamespace(actors=actors, servers=servers, boundaries={}, dataflows=flows)


def context_file(tmp_path, max_paths=1):
    ctx = {
        "attack_objectives": [{"id": "obj", "name": "Cut power", "target_asset_names": ["SCADA"],
                               "mitre_final_tactic": "impact"}],
        "threat_actors": [{"id": "apt", "name": "APT", "sophistication": "expert", "objectives": ["obj"],
                           "entry_preference": "internet-facing"}],
        "risk_criteria": {"max_hops": 6, "max_paths_per_objective": max_paths, "acceptable_risk_score": 5.0,
                          "gdaf_min_technique_score": 0.1},
    }
    path = tmp_path / "ctx.yaml"
    path.write_text(yaml.dump(ctx), encoding="utf-8")
    return str(path)


def _techniques(asset_type="", *args, **kwargs):
    if "vpn" in str(asset_type):
        return [ScoredTechnique(id="T1078", name="Valid Accounts", tactics=["initial-access"], score=2.0,
                                rationale="test")]
    return [ScoredTechnique(id="T1204", name="User Execution", tactics=["execution"], score=1.0, rationale="test")]


@pytest.fixture
def engine(tmp_path, monkeypatch):
    monkeypatch.setattr(AssetTechniqueMapper, "get_techniques",
                        lambda self, asset_type="", *a, **k: _techniques(asset_type))
    GDAFEngine._scoring_config = None
    return GDAFEngine(utility_model(), context_path=context_file(tmp_path))


def test_needs_credentials():
    assert needs_credentials({"is_authenticated": True})
    assert needs_credentials({"authentication": "credentials"})
    assert not needs_credentials({"is_authenticated": False, "authentication": "none"})


def test_a_device_where_the_user_types_a_login_gets_a_credential_reuse_edge(engine):
    graph = engine._build_graph()
    reuse = [e for e in graph["Workstation"]["edges"] if e.get("credential_reuse")]
    assert [e["target"] for e in reuse] == ["VPN"]
    assert reuse[0]["via_actor"] == "Employee" and reuse[0]["source_flow"] == "Employee->VPN"
    # Only the user's own devices: the mail server gets no such edge
    assert not any(e.get("credential_reuse") for e in graph["Mail"]["edges"])


def test_the_credential_chain_is_kept_even_when_the_short_path_scores_higher(engine):
    scenarios = engine.run()
    routes = {tuple(h.asset_name for h in s.hops): s for s in scenarios}
    assert ("VPN", "SCADA") in routes  # max_paths_per_objective = 1: the best path
    chain = routes[("Mail", "Workstation", "VPN", "SCADA")]
    assert chain.credential_chain and not routes[("VPN", "SCADA")].credential_chain
    vpn_hop = chain.hops[2]
    assert vpn_hop.credential_reuse and vpn_hop.enablers[0] == "T1056.001"
    assert "credentials" in vpn_hop.grants and not vpn_hop.unmet


# ── EBIOS RM treatment plan ──────────────────────────────────────────────────

def test_priority_countermeasures_put_mfa_first_for_valid_accounts():
    assert "D3-MFA" in treatment_priorities()["priority"]["T1078"]
    ids = [c["id"] for c in _countermeasures(["T1078", "T1133", "T1190"])]
    assert ids[0] == "D3-MFA" and "D3-SU" in ids and len(ids) == 3
    # Sub-techniques use their family's entry
    assert _countermeasures(["T1078.002"])[0]["id"] == "D3-MFA"
    # Without a priority entry, the ranked D3FEND list is unchanged
    assert [c["id"] for c in _countermeasures(["T1005"])] == \
        [c["id"] for c in _countermeasures(["T1005"], limit=3)]


def threat(tid, target, level, score, measures, stride="Spoofing"):
    return {"id": tid, "target": target, "stride_category": stride, "description": f"threat on {target}",
            "severity": {"level": level, "score": score}, "mitre_techniques": [], "mitigations": measures}


THREATS = [
    threat("T-0001", "VPN", "HIGH", 8.5, ["Require phishing-resistant MFA", "Patch the gateway"]),
    threat("T-0002", "VPN-to-SCADA", "HIGH", 8.2, ["End remote access in a jump host with MFA"]),
    threat("T-0003", "VPN", "MEDIUM", 5.0, ["Alert on unusual sign-ins"]),
    threat("T-0004", "SCADA", "MEDIUM", 6.0, ["Keep offline images and a manual procedure"],
           stride="Denial of Service"),
]


def test_threat_measures_take_high_threats_first_and_merge_duplicates():
    index = threat_index(THREATS + [threat("T-0005", "VPN", "CRITICAL", 9.0, ["Patch the gateway"])])
    measures = threat_measures(index, ["VPN", "VPN-to-SCADA"])
    assert [m["name"] for m in measures] == ["Patch the gateway", "Require phishing-resistant MFA",
                                             "End remote access in a jump host with MFA"]
    assert measures[0]["threats"] == ["T-0005", "T-0001"]
    # MEDIUM only when nothing is HIGH or CRITICAL
    assert [m["name"] for m in threat_measures(index, ["SCADA"])] == ["Keep offline images and a manual procedure"]


def _hop(asset, tid, flow, authenticated=False):
    return AttackHop(asset_name=asset, asset_type="server",
                     techniques=[ScoredTechnique(id=tid, name=tid, tactics=["initial-access"], score=1.0,
                                                 rationale="t")],
                     dataflow_name=flow, protocol="https", is_encrypted=True, is_authenticated=authenticated,
                     hop_score=1.0, hop_position="entry")


def _scenario(sid, hops, risk="CRITICAL", actor="apt"):
    return AttackScenario(scenario_id=sid, objective_id="obj", objective_name="Cut power",
                          objective_description="", objective_business_impact="",
                          objective_mitre_final_tactic="impact", actor_id=actor, actor_name=actor.upper(),
                          actor_sophistication="expert", entry_point="Attacker", target_asset=hops[-1].asset_name,
                          hops=hops, path_score=4.5, risk_level=risk, detection_coverage=0.0,
                          unacceptable_risk=True)


CTX = {
    "feared_events": [{"id": "FE-01", "name": "Grid down", "business_value": "Power", "severity": "G4",
                       "criteria": ["D", "I"]}],
    "attack_objectives": [{"id": "obj", "name": "Cut power", "feared_event": "FE-01",
                           "target_asset_names": ["SCADA"]}],
    "threat_actors": [{"id": "apt", "name": "APT", "sophistication": "expert", "objectives": ["obj"]}],
}


def tm():
    corp = SimpleNamespace(name="Corp", isTrusted=True)
    return SimpleNamespace(tm=SimpleNamespace(name="Grid"), data_objects={},
                           servers=[{"name": n, "type": "server", "boundary": corp} for n in ("VPN", "SCADA")],
                           actors=[], dataflows=[])


def test_plan_starts_with_the_report_measures_then_mfa_and_adds_recovery():
    paths = [_scenario("S1", [_hop("VPN", "T1078", "Internet-to-VPN"), _hop("SCADA", "T0855", "VPN-to-SCADA")]),
             _scenario("S2", [_hop("VPN", "T1133", "Internet-to-VPN"), _hop("SCADA", "T0831", "VPN-to-SCADA")])]
    w5 = build_ebios_rm(tm(), paths, CTX, threats=THREATS)["workshop5"]
    vpn = [a for a in w5["action_plan"] if a["element"] == "VPN"]
    assert [a["source"] for a in vpn[:3]] == ["threat"] * 3
    assert vpn[0]["name"] == "Require phishing-resistant MFA" and vpn[0]["threats"] == ["T-0001"]
    assert vpn[0]["effort_estimated"]
    d3f = [a["id"] for a in vpn if a["source"] == "d3fend"]
    assert d3f[0] == "D3-MFA"
    recover = [a for a in w5["action_plan"] if a["priority"] == "recover"]
    assert {a["element"] for a in recover} == {"SCADA"}
    # The report's own recovery measure; the generic D3FEND restore rows only without one
    assert [a["name"] for a in recover] == ["Keep offline images and a manual procedure"]
    assert w5["gaps"] == []
    w5 = build_ebios_rm(tm(), paths, CTX, threats=THREATS[:3])["workshop5"]
    assert {a["id"] for a in w5["action_plan"] if a["priority"] == "recover"} == {"D3-RS", "D3-RC"}


def test_acceptable_risk_from_a_login_flow_is_flagged():
    paths = [_scenario("S1", [_hop("VPN", "T1078", "Experimenter-Upload", authenticated=True),
                              _hop("SCADA", "T0855", "VPN-to-SCADA")], risk="LOW")]
    ctx = dict(CTX, feared_events=[dict(CTX["feared_events"][0], severity="G2")])
    risk = build_ebios_rm(tm(), paths, ctx, threats=THREATS)["workshop5"]["risks"][0]
    assert risk["level"] == "low" and risk["consistency"] == "legitimate_access"


def test_written_plan_shows_sources_and_recovery(tmp_path):
    from threat_analysis.generation import compliance_report as cr
    paths = [_scenario("S1", [_hop("VPN", "T1078", "Internet-to-VPN"), _hop("SCADA", "T0855", "VPN-to-SCADA")])]
    data = build_ebios_rm(tm(), paths, CTX, threats=THREATS)
    out = tmp_path / "plan.xlsx"
    cr.write_ebios_rm_xlsx(data, out)
    import openpyxl
    rows = list(openpyxl.load_workbook(out)["W5 Treatment plan"].iter_rows(values_only=True))
    assert rows[0][:3] == ("Priority", "Measure", "Source")
    assert any(r[0] == "Recovery" for r in rows[1:])
    html = cr._env().get_template("ebios_rm_report.html").render(d=data, phases=cr.PHASES, graphs={})
    assert "Require phishing-resistant MFA" in html and "prio-recover" in html


def test_phishing_edge_only_when_the_model_draws_no_way_to_the_device(tmp_path, monkeypatch):
    monkeypatch.setattr(AssetTechniqueMapper, "get_techniques",
                        lambda self, asset_type="", *a, **k: _techniques(asset_type))
    GDAFEngine._scoring_config = None
    # The mail server reaches the workstation: no extra edge
    graph = GDAFEngine(utility_model(), context_path=context_file(tmp_path))._build_graph()
    assert not any(e.get("phishing") for e in graph["Attacker"]["edges"])
    # Without the mail server (Ukraine 2016 model), the attacker phishes the workstation
    model = utility_model()
    model.servers = [s for s in model.servers if s["name"] != "Mail"]
    model.dataflows = [f for f in model.dataflows if "Mail" not in f.name]
    engine = GDAFEngine(model, context_path=context_file(tmp_path))
    phishing = [e for e in engine._build_graph()["Attacker"]["edges"] if e.get("phishing")]
    assert [e["target"] for e in phishing] == ["Workstation"]
    chains = [s for s in engine.run() if s.credential_chain]
    assert chains and [h.asset_name for h in chains[0].hops] == ["Workstation", "VPN", "SCADA"]


# ── Workshop 1 is declared, workshops 3-5 are computed ───────────────────────

def test_business_validation_is_read_from_the_context_and_shown(tmp_path):
    from threat_analysis.generation import compliance_report as cr
    paths = [_scenario("S1", [_hop("VPN", "T1078", "Internet-to-VPN"), _hop("SCADA", "T0855", "VPN-to-SCADA")])]
    data = build_ebios_rm(tm(), paths, CTX, threats=THREATS)
    assert data["business_validation"]["validated"] is False
    html = cr._env().get_template("ebios_rm_report.html").render(d=data, phases=cr.PHASES, graphs={})
    assert "Workshop 1 not validated by the business owners." in html
    assert "What SecOpsTM automates" in html and "computed from the model" in html
    ctx = dict(CTX, ebios_rm={"business_validation": {"by": "Head of operations", "date": "2026-11-02"}})
    data = build_ebios_rm(tm(), paths, ctx, threats=THREATS)
    assert data["business_validation"] == {"validated": True, "by": "Head of operations",
                                           "date": "2026-11-02", "note": ""}
    html = cr._env().get_template("ebios_rm_report.html").render(d=data, phases=cr.PHASES, graphs={})
    assert "validated with the business owners by Head of operations on 2026-11-02" in html
    assert "not validated" not in html
    # A validation with no name does not count
    ctx = dict(CTX, ebios_rm={"business_validation": {"date": "2026-11-02"}})
    assert build_ebios_rm(tm(), paths, ctx)["business_validation"]["validated"] is False
