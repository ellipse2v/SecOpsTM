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

"""EBIOS RM and SPARTA deliverables (threat_analysis/core/ebios_rm.py, sparta_report.py)."""

import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from threat_analysis.core.asset_technique_mapper import ScoredTechnique
from threat_analysis.core.ebios_rm import (
    build_ebios_rm,
    parse_severity,
    phase_of,
    risk_level,
    severity_from_score,
)
from threat_analysis.core.gdaf_engine import AttackHop, AttackScenario
from threat_analysis.core.sparta_report import build_sparta_report, classify_segments, is_space_model
from threat_analysis.generation import compliance_report

REPO = Path(__file__).resolve().parents[1]


# ── helpers ──────────────────────────────────────────────────────────────────

def tech(tid, tactics, name=None):
    return ScoredTechnique(id=tid, name=name or tid, tactics=list(tactics), score=1.0, rationale="test")


def hop(asset, techniques, position="intermediate", flow=""):
    return AttackHop(asset_name=asset, asset_type="server", techniques=techniques, dataflow_name=flow,
                     protocol="HTTPS", is_encrypted=False, is_authenticated=False, hop_score=1.0,
                     hop_position=position)


def scenario(sid, objective, actor, hops, risk="HIGH", score=3.0, entry="Attacker"):
    return AttackScenario(
        scenario_id=sid, objective_id=objective, objective_name=objective.upper(), objective_description="",
        objective_business_impact="", objective_mitre_final_tactic="impact", actor_id=actor,
        actor_name=actor.upper(), actor_sophistication="high", entry_point=entry,
        target_asset=hops[-1].asset_name, hops=hops, path_score=score, risk_level=risk,
        detection_coverage=0.0, unacceptable_risk=False)


def boundary(name, trusted):
    return SimpleNamespace(name=name, isTrusted=trusted)


def model(servers, flows=(), actors=()):
    dmz, lan = boundary("DMZ", False), boundary("LAN", True)
    zone = {"dmz": dmz, "lan": lan}
    return SimpleNamespace(
        tm=SimpleNamespace(name="Test model"),
        servers=[{"name": n, "type": t, "boundary": zone[z]} for n, t, z in servers],
        actors=[{"name": a, "boundary": dmz} for a in actors],
        data_objects={},
        dataflows=[SimpleNamespace(source=SimpleNamespace(name=s), sink=SimpleNamespace(name=d)) for s, d in flows],
    )


CONTEXT = {
    "system_description": "Web shop",
    "business_goals_to_protect": ["Customer trust"],
    "compliance_requirements": ["ISO 27001"],
    "feared_events": [
        {"id": "FE-01", "name": "Customer data leaked", "business_value": "Customer data confidentiality",
         "impacts": ["GDPR fine"], "severity": "G4"},
    ],
    "attack_objectives": [
        {"id": "obj-db", "name": "Steal the database", "feared_event": "FE-01", "target_asset_names": ["DB"]},
        {"id": "obj-web", "name": "Deface the site", "min_severity_score": 5.5, "business_impact": "Brand damage"},
    ],
    "threat_actors": [
        {"id": "crime", "name": "Cybercriminal", "sophistication": "high", "objectives": ["obj-db", "obj-web"]},
        {"id": "kid", "name": "Script kiddie", "sophistication": "low", "objectives": ["obj-web"]},
    ],
}


def web_model_and_paths():
    tm = model([("Web", "web-server", "dmz"), ("App", "app-server", "lan"), ("DB", "database", "lan")],
               flows=[("Web", "App"), ("App", "DB")])
    critical = scenario("S1", "obj-db", "crime", [
        hop("Web", [tech("T1595", ["reconnaissance"]), tech("T1190", ["initial-access"])], "entry", "f1"),
        hop("App", [tech("T1021", ["lateral-movement"])], "intermediate", "f2"),
        hop("DB", [tech("T1005", ["collection"]), tech("T1078", ["defense-evasion"])], "target", "f3"),
    ], risk="CRITICAL", score=4.5)
    medium = scenario("S2", "obj-db", "crime", [
        hop("Web", [tech("T1190", ["initial-access"])], "entry", "f1"),
        hop("DB", [tech("T1078", ["defense-evasion"])], "target", "f4"),
    ], risk="MEDIUM", score=2.0)
    deface = scenario("S3", "obj-web", "crime", [
        hop("Web", [tech("T1491", ["impact"])], "entry", "f1"),
    ], risk="LOW", score=1.0)
    return tm, [critical, medium, deface]


# ── scales ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("value,expected", [("G3", 3), ("g1", 1), (4, 4), ("2", 2), ("G5", None), (None, None),
                                            (True, None), ("high", None)])
def test_parse_severity(value, expected):
    assert parse_severity(value) == expected


@pytest.mark.parametrize("score,expected", [(9.5, 4), (7.0, 3), (5.5, 2), (2, 1), (None, None), ("x", None)])
def test_severity_from_score(score, expected):
    assert severity_from_score(score) == expected


def test_risk_level_default_and_custom_thresholds():
    assert risk_level(4, 3) == "high"
    assert risk_level(2, 2) == "medium"
    assert risk_level(1, 3) == "low"
    assert risk_level(2, 2, {"medium": 5}) == "low"


@pytest.mark.parametrize("tactics,position,expected", [
    (["reconnaissance"], "intermediate", "know"),
    (["initial-access"], "entry", "enter"),
    (["lateral-movement"], "intermediate", "find"),
    (["initial-access"], "intermediate", "find"),
    (["defense-evasion"], "target", "exploit"),
    (["impact"], "entry", "exploit"),
    (["ST0009"], "intermediate", "exploit"),
    (["ST0003"], "single", "enter"),
    (["ST0004"], "single", "exploit"),
    (["inhibit-response-function"], "intermediate", "exploit"),
])
def test_phase_of(tactics, position, expected):
    assert phase_of(tactics, position) == expected


# ── EBIOS RM ─────────────────────────────────────────────────────────────────

def test_workshop1_feared_events_declared_and_estimated():
    tm, paths = web_model_and_paths()
    d = build_ebios_rm(tm, paths, CONTEXT)
    events = {e["id"]: e for e in d["workshop1"]["feared_events"]}
    assert events["FE-01"]["severity"] == 4 and events["FE-01"]["source"] == "declared"
    assert events["FE-01"]["objectives"] == ["obj-db"]
    # an objective with no feared event becomes one, with an estimated severity
    assert events["FE-obj-web"]["severity"] == 2 and events["FE-obj-web"]["source"] == "estimated"
    assert d["estimated_values"] == ["FE-obj-web"]
    values = {v["name"]: v for v in d["workshop1"]["business_values"]}
    assert values["Customer data confidentiality"]["supporting_assets"] == ["DB"]
    assert "Customer trust" in values
    assert d["workshop1"]["security_baseline"][0]["reference"] == "ISO 27001"
    assert {a["name"] for a in d["workshop1"]["supporting_assets"]} == {"Web", "App", "DB"}


def test_workshop2_pairs_retained_when_gdaf_finds_a_path():
    tm, paths = web_model_and_paths()
    d = build_ebios_rm(tm, paths, CONTEXT)
    ros = {ro["id"]: ro for ro in d["workshop2"]["risk_origins"]}
    crime = {p["objective_id"]: p for p in ros["crime"]["target_objectives"]}
    assert crime["obj-db"]["paths"] == 2 and crime["obj-db"]["retained"]
    assert crime["obj-db"]["pertinence"] == "high"
    kid = ros["kid"]["target_objectives"][0]
    assert kid["pertinence"] == "low" and not kid["retained"]


def test_workshops_3_4_group_paths_and_take_the_worst_likelihood():
    tm, paths = web_model_and_paths()
    d = build_ebios_rm(tm, paths, CONTEXT, lang="en")
    strategic = {s["objective_id"]: s for s in d["workshop3"]["strategic_scenarios"]}
    db = strategic["obj-db"]
    assert db["likelihood"] == 4 and db["severity"] == 4
    assert len(db["operational"]) == 2 and db["entry_points"] == ["Web"]
    ops = {o["gdaf_id"]: o for o in d["workshop4"]["operational_scenarios"]}
    phases = {k: [x["id"] for x in v] for k, v in ops["S1"]["phases"].items()}
    assert phases == {"know": ["T1595"], "enter": ["T1190"], "find": ["T1021"], "exploit": ["T1005", "T1078"]}
    assert ops["S2"]["likelihood"] == 2 and ops["S3"]["likelihood"] == 1
    assert ops["S3"]["phases"]["exploit"][0]["id"] == "T1491"
    assert d["labels"]["phase"]["enter"] == "Get in"


def test_estimated_stakeholders_skip_trusted_entries():
    tm, paths = web_model_and_paths()
    d = build_ebios_rm(tm, paths, CONTEXT)
    stakeholders = d["workshop3"]["stakeholders"]
    assert [s["name"] for s in stakeholders] == ["Web"]
    st = stakeholders[0]
    assert st["source"] == "estimated"
    # one flow (Web -> App) with a trusted element, unauthenticated: dependency 1, penetration 2,
    # maturity and trust 2 by default -> 1 x 2 / (2 x 2)
    assert st["calc"] == {"dependency": 1.0, "penetration": 2.0, "maturity": 2.0, "trust": 2.0,
                          "exposure": 2.0, "reliability": 4.0, "threat_level": 0.5}
    assert st["zone"] == "watch"
    assert build_ebios_rm(tm, paths, CONTEXT)["estimated"]["stakeholders"] is True


def test_declared_stakeholders_get_the_ebios_threat_level():
    tm, paths = web_model_and_paths()
    ctx = dict(CONTEXT, stakeholders=[{"name": "Hosting provider", "elements": ["Web"], "dependency": 4,
                                       "penetration": 3, "maturity": 2, "trust": 2}])
    d = build_ebios_rm(tm, paths, ctx)
    st = d["workshop3"]["stakeholders"][0]
    assert st["threat_level"] == 3.0 and st["scenarios"] == 3
    assert st["calc"]["exposure"] == 12 and st["calc"]["reliability"] == 4 and st["zone"] == "danger"
    assert all(s["stakeholders"] == ["Hosting provider"] for s in d["workshop3"]["strategic_scenarios"])


def test_workshop5_risk_map_measures_and_residual():
    tm, paths = web_model_and_paths()
    d = build_ebios_rm(tm, paths, CONTEXT)
    w5 = d["workshop5"]
    risks = {r["strategic"]: r for r in w5["risks"]}
    first = w5["risks"][0]
    assert first["severity"] == 4 and first["likelihood"] == 4 and first["level"] == "high"
    g4 = next(row for row in w5["risk_map"] if row["severity"] == 4)
    assert first["id"] in g4["cells"][3]["risks"]
    # Dataflow f1 into Web is on every path (Web itself is the target of S3, never proposed):
    # treating it cuts them all, residual likelihood falls to V1
    assert w5["measures"][0]["name"] == "f1" and w5["measures"][0]["kind"] == "dataflow"
    assert w5["measures"][0]["scenarios_cut"] == 3
    assert w5["share_of_paths_cut"] == 1.0
    assert all(r["residual_likelihood"] == 1 for r in risks.values())
    assert first["residual_level"] == "medium"  # G4 x V1 = 4
    assert any(c["id"].startswith("D3-") for c in w5["measures"][0]["countermeasures"])


def test_ebios_without_paths_still_fills_workshops_1_and_2():
    tm, _ = web_model_and_paths()
    d = build_ebios_rm(tm, [], CONTEXT)
    assert d["workshop3"]["strategic_scenarios"] == [] and d["workshop5"]["risks"] == []
    assert len(d["workshop1"]["feared_events"]) == 2
    assert not any(p["retained"] for ro in d["workshop2"]["risk_origins"] for p in ro["target_objectives"])


# ── SPARTA ───────────────────────────────────────────────────────────────────

def space_model_and_paths():
    tm = model([("MCS", "server", "lan"), ("GS", "ground-station", "dmz"), ("TTC", "ttc-link", "dmz"),
                ("OBC", "onboard-computer", "dmz"), ("Office", "workstation", "lan")],
               flows=[("MCS", "TTC"), ("GS", "TTC"), ("TTC", "OBC"), ("Office", "MCS")])
    path = scenario("P1", "obj-sat", "apt", [
        hop("GS", [tech("T1078", ["initial-access"]), tech("IA-0007", ["ST0003"])], "entry", "a"),
        hop("TTC", [tech("EX-0001.01", ["ST0004"])], "intermediate", "b"),
        hop("OBC", [tech("EX-0012.03", ["ST0004"]), tech("IMP-0012", ["ST0009"]), tech("NOT-0000", ["ST0009"])],
            "target", "c"),
    ], risk="HIGH")
    ground_only = scenario("P2", "obj-office", "apt", [hop("Office", [tech("T1566", ["initial-access"])], "entry")])
    return tm, [path, ground_only]


def test_classify_segments_space_link_ground_and_commanding():
    tm, _ = space_model_and_paths()
    seg = classify_segments(tm)
    assert seg == {"MCS": "ground", "GS": "ground", "TTC": "link", "OBC": "space", "Office": "other"}
    assert is_space_model(tm)
    assert not is_space_model(model([("Web", "web-server", "dmz")]))


def test_sparta_report_matrix_assets_paths_and_countermeasures():
    tm, paths = space_model_and_paths()
    d = build_sparta_report(tm, paths)
    assert d["sparta_version"].startswith("v4")
    cols = {c["tactic_id"]: [t["id"] for t in c["techniques"]] for c in d["matrix"]}
    assert cols["ST0003"] == ["IA-0007"] and set(cols["ST0004"]) == {"EX-0001.01", "EX-0012.03"}
    assert cols["ST0009"] == ["IMP-0012"]  # unknown SPARTA ids are dropped
    assert d["coverage"]["techniques"] == 4 and d["coverage"]["paths"] == 1 and d["coverage"]["paths_total"] == 2
    assert [a["name"] for a in d["assets"]] == ["OBC", "TTC", "GS"]  # space, link, ground
    assert [step["asset"] for step in d["paths"][0]["chain"]] == ["GS", "TTC", "OBC"]
    by_tech = {c["technique"]: c for c in d["countermeasures"]}
    # IA-0007 has an ATT&CK equivalent in the crosswalk, so D3FEND countermeasures; EX-0012.03 has none
    assert by_tech["EX-0012.03"]["via_attack"] == [] and by_tech["EX-0012.03"]["countermeasures"] == []
    assert all(m["id"].startswith("D3-") for c in by_tech.values() for m in c["countermeasures"])


# ── writers and CLI ──────────────────────────────────────────────────────────

def test_write_sparta_skips_a_non_space_model(tmp_path):
    tm = model([("Web", "web-server", "dmz")])
    assert compliance_report.write_sparta(tm, tmp_path) == {}


def test_write_ebios_skips_a_model_without_context(tmp_path):
    tm = model([("Web", "web-server", "dmz")])
    tm.gdaf_scenarios, tm.gdaf_context = [], {}
    assert compliance_report.write_ebios_rm(tm, tmp_path) == {}


def test_write_compliance_never_raises(tmp_path):
    tm, paths = web_model_and_paths()
    tm.gdaf_scenarios, tm.gdaf_context = paths, CONTEXT
    with patch.object(compliance_report, "build_ebios_rm", side_effect=RuntimeError("boom")):
        assert compliance_report.write_compliance(tm, tmp_path, ["ebios-rm"]) == {"ebios-rm": {}}


def test_write_ebios_rm_html_xlsx_json(tmp_path):
    from openpyxl import load_workbook

    tm, paths = web_model_and_paths()
    tm.gdaf_scenarios, tm.gdaf_context = paths, CONTEXT
    out = compliance_report.write_ebios_rm(tm, tmp_path, lang="fr")
    html = Path(out["html"]).read_text(encoding="utf-8")
    assert "Atelier 5" in html and "Customer data leaked" in html and "FE-obj-web" in html
    assert json.loads(Path(out["json"]).read_text(encoding="utf-8"))["method"] == "EBIOS Risk Manager"
    wb = load_workbook(out["xlsx"])
    assert len(wb.sheetnames) == 11 and wb.sheetnames[0] == "A1 Valeurs métier"
    assert wb.sheetnames[-1] == "Échelles" and wb["Échelles"].max_row == 1 + 4 + 4 + 3 + 4
    assert "Annexe — Échelles et définitions" in html and "Déroulé" in html
    assert wb["A5 Risques"].max_row == 1 + len(build_ebios_rm(tm, paths, CONTEXT)["workshop5"]["risks"])


def test_satellite_template_end_to_end(tmp_path):
    """The Satellite_Ground_Segment template declares feared events and stakeholders."""
    from threat_analysis.core.cve_service import CVEService
    from threat_analysis.core.model_factory import create_threat_model, pytm_build_lock

    model_md = REPO / "threatModel_Template" / "Satellite_Ground_Segment" / "model.md"
    with pytm_build_lock(), patch.object(sys, "argv", ["secopstm"]):  # pytm parses argv
        tm = create_threat_model(model_md.read_text(encoding="utf-8"), "sat", "test",
                                 CVEService(REPO, REPO / "cve_definitions.yml"), validate=False,
                                 model_file_path=str(model_md))
        tm.process_threats()
    written = compliance_report.write_compliance(tm, tmp_path, ["ebios-rm", "sparta"], lang="en")
    ebios = json.loads(Path(written["ebios-rm"]["json"]).read_text(encoding="utf-8"))
    assert ebios["estimated_values"] == []
    assert ebios["estimated"] == {"severity": [], "criteria": [], "nature": [], "stakeholders": False}
    assert {s["name"] for s in ebios["workshop3"]["stakeholders"]} == {"Ground station service provider", "AIT integrator"}
    assert ebios["workshop5"]["risks"] and ebios["workshop5"]["measures"]
    sparta = json.loads(Path(written["sparta"]["json"]).read_text(encoding="utf-8"))
    assert sparta["coverage"]["tactics_hit"] >= 5
    assert "Space link" in Path(written["sparta"]["html"]).read_text(encoding="utf-8")


def test_cli_flags_parse():
    from threat_analysis.__main__ import CustomArgumentParser

    with patch.object(sys, "argv", ["secopstm", "--ebios-rm", "--sparta", "--compliance-lang", "en"]):
        args, _ = CustomArgumentParser({}).parse_args()
    assert args.ebios_rm and args.sparta and args.compliance_lang == "en"


# ── feedback round 1: natures, DICT, narratives, effort, graphs ─────────────

from threat_analysis.core.ebios_rm import (  # noqa: E402
    estimate_criteria,
    measure_effort,
    parse_criteria,
    priority_of,
    stakeholder_zone,
)


@pytest.mark.parametrize("value,expected", [
    (["I", "d"], ["D", "I"]), ("DIC", ["D", "I", "C"]), (["availability", "Confidentialité"], ["D", "C"]),
    (["traçabilité"], ["T"]), (None, []), (["nonsense"], []),
])
def test_parse_criteria(value, expected):
    assert parse_criteria(value) == expected


def test_estimate_criteria_from_final_tactic():
    assert estimate_criteria([{"mitre_final_tactic": "impact"}]) == ["D", "I"]
    assert estimate_criteria([{"mitre_final_tactic": "exfiltration"}, {"mitre_final_tactic": "persistence"}]) == ["I", "C"]
    assert estimate_criteria([]) == ["I"]


def test_feared_event_criteria_declared_or_estimated():
    tm, paths = web_model_and_paths()
    ctx = json.loads(json.dumps(CONTEXT))
    ctx["feared_events"][0]["criteria"] = ["C"]
    ctx["attack_objectives"][1]["mitre_final_tactic"] = "impact"
    d = build_ebios_rm(tm, paths, ctx)
    events = {e["id"]: e for e in d["workshop1"]["feared_events"]}
    assert events["FE-01"]["criteria"] == ["C"] and events["FE-01"]["criteria_source"] == "declared"
    assert events["FE-obj-web"]["criteria"] == ["D", "I"] and events["FE-obj-web"]["criteria_source"] == "estimated"
    assert d["estimated"]["criteria"] == ["FE-obj-web"]


def test_business_values_have_a_nature_and_no_feared_event_column():
    tm, paths = web_model_and_paths()
    ctx = dict(CONTEXT, business_values=[{"id": "BV-A", "name": "Online sales", "nature": "processus",
                                          "description": "Selling online"}])
    ctx["feared_events"] = [dict(CONTEXT["feared_events"][0], business_value="BV-A")]
    d = build_ebios_rm(tm, paths, ctx)
    values = {v["name"]: v for v in d["workshop1"]["business_values"]}
    assert values["Online sales"]["nature"] == "process" and values["Online sales"]["nature_source"] == "declared"
    assert values["Online sales"]["supporting_assets"] == ["DB"]
    assert "feared_events" not in values["Online sales"]
    # a feared event may point to its business value by id
    fe = d["workshop1"]["feared_events"][0]
    assert fe["business_value"] == "Online sales" and fe["business_value_id"] == "BV-A"
    # an undeclared value gets a guessed nature, flagged
    assert values["Customer trust"]["nature"] == "process" and values["Customer trust"]["nature_source"] == "estimated"
    assert values["Customer trust"]["id"] in d["estimated"]["nature"]


def test_strategic_narrative_and_operational_writeup():
    tm, paths = web_model_and_paths()
    d = build_ebios_rm(tm, paths, CONTEXT, lang="en")
    ss = next(s for s in d["workshop3"]["strategic_scenarios"] if s["objective_id"] == "obj-db")
    assert ss["narrative"].startswith("CRIME (sophistication high) targets “OBJ-DB”.")
    assert "Customer data leaked" in ss["narrative"] and "G4 Critical" in ss["narrative"]
    so = next(o for o in d["workshop4"]["operational_scenarios"] if o["gdaf_id"] == "S1")
    assert so["writeup"][0].startswith("Web: CRIME reaches it from Attacker through dataflow f1 (HTTPS, not encrypted")
    assert so["writeup"][1].startswith("App: it moves on from Web")
    assert so["writeup"][2].startswith("DB (target): it reaches it from App")
    assert so["writeup"][-1] == "Outcome: “Customer data leaked”."
    fr = build_ebios_rm(tm, paths, CONTEXT, lang="fr")
    assert "vise « OBJ-DB »" in fr["workshop3"]["strategic_scenarios"][0]["narrative"]


@pytest.mark.parametrize("cm,segment,expected", [
    ({"id": "D3-SPP", "tactic": "Harden"}, "", "low"),
    ({"id": "D3-SPP", "tactic": "Harden"}, "space", "medium"),
    ({"id": "D3-XYZ", "tactic": "Detect"}, "", "medium"),
    ({"id": "D3-XYZ", "tactic": "Model"}, "", "low"),
    ({"id": "D3-TBI", "tactic": "Harden"}, "space", "high"),
])
def test_measure_effort(cm, segment, expected):
    assert measure_effort(cm, segment) == expected


def test_measure_effort_override_and_priority():
    assert measure_effort({"id": "D3-TBI", "tactic": "Harden"}, "", {"D3-TBI": "low"}) == "low"
    assert priority_of("low", 0.5) == "quick_win"
    assert priority_of("low", 0.1) == "complement"
    assert priority_of("medium", 0.3) == "major"
    assert priority_of("high", 0.1) == "reconsider"


def test_stakeholder_zone_thresholds():
    assert stakeholder_zone(3.0) == "danger" and stakeholder_zone(2.0) == "control"
    assert stakeholder_zone(0.5) == "watch" and stakeholder_zone(None) == ""
    assert stakeholder_zone(2.0, {"danger": 2}) == "danger"


def test_action_plan_sorted_with_effort_and_priority():
    tm, paths = web_model_and_paths()
    w5 = build_ebios_rm(tm, paths, CONTEXT)["workshop5"]
    plan = w5["action_plan"]
    assert plan and all(a["effort"] in ("low", "medium", "high") for a in plan)
    order = ["quick_win", "major", "complement", "reconsider"]
    assert [order.index(a["priority"]) for a in plan] == sorted(order.index(a["priority"]) for a in plan)
    assert w5["quick_wins"] == sum(1 for a in plan if a["priority"] == "quick_win")


@pytest.mark.skipif(not __import__("shutil").which("dot"), reason="graphviz not installed")
def test_scenario_graphs_drawn_per_strategic_scenario():
    tm, paths = web_model_and_paths()
    d = build_ebios_rm(tm, paths, CONTEXT)
    graphs = compliance_report.scenario_graphs(d)
    assert set(graphs) == {"all"} | {s["id"] for s in d["workshop3"]["strategic_scenarios"]}
    assert all(svg.startswith("<svg") for svg in graphs.values())
    assert "CRIME" in graphs["all"]


def test_scenario_graphs_without_graphviz():
    tm, paths = web_model_and_paths()
    d = build_ebios_rm(tm, paths, CONTEXT)
    with patch.object(compliance_report.shutil, "which", return_value=None):
        assert compliance_report.scenario_graphs(d) == {}


def test_dot_labels_are_escaped():
    assert compliance_report._dot_id('a "b"\nc') == '"a \\"b\\"\\nc"'


def test_missing_ai_sections_explain_why():
    from threat_analysis.generation.report_generator import ReportGenerator

    gen = ReportGenerator.__new__(ReportGenerator)
    gen.ai_provider = None
    gen._debate_config = {"enabled": True}
    tm = SimpleNamespace(gdaf_scenarios=[1])
    missing = {m["section"]: m["reason"] for m in gen._missing_ai_sections(tm, [{}], {}, [])}
    assert missing["CISO Risk Briefing"].startswith("no LLM")
    assert missing["Adversarial Review (Red/Blue debate)"].startswith("no LLM")
    gen._debate_config = {"enabled": False}
    assert "disabled" in gen._missing_ai_sections(tm, [{}], {}, [])[1]["reason"]
    gen._debate_config, gen.ai_provider = {"enabled": True}, object()
    tm.gdaf_scenarios = []
    reasons = [m["reason"] for m in gen._missing_ai_sections(tm, [{}], {}, [])]
    assert reasons[0].startswith("the LLM returned no briefing") and reasons[1].startswith("no GDAF attack paths")
    assert gen._missing_ai_sections(tm, [{}], {"posture_score": 5}, ["x"]) == []


# ── feedback round 2: link with the main report's threats, matrices, language ─

from threat_analysis.core.ebios_rm import (  # noqa: E402
    linked_threats,
    threat_consistency,
    threat_index,
    threat_summary,
)


def report_threat(tid, target, level, score, techniques=()):
    return {"id": tid, "target": target, "stride_category": "Tampering", "description": f"threat on {target}",
            "severity": {"level": level, "score": score},
            "mitre_techniques": [{"id": t, "name": t} for t in techniques]}


REPORT_THREATS = [
    report_threat("T-0001", "Web", "CRITICAL", 9.5, ["T1190"]),
    report_threat("T-0002", "Web", "HIGH", 8.0, ["T1110"]),
    report_threat("T-0003", "DB", "MEDIUM", 5.0, ["T1005.001"]),
    report_threat("T-0004", "f2", "LOW", 2.0),
    {"target": "Web", "description": "no id: not linkable"},
]


def test_threat_index_keeps_only_threats_with_a_report_id():
    index = threat_index(REPORT_THREATS)
    assert sorted(index) == ["DB", "Web", "f2"]
    assert [r["id"] for r in index["Web"]] == ["T-0001", "T-0002"]
    assert index["DB"][0]["techniques"] == ["T1005"]


def test_linked_threats_put_shared_techniques_first_then_score():
    index = threat_index(REPORT_THREATS)
    assert [r["id"] for r in linked_threats(index, ["Web"], ["T1110"])] == ["T-0002", "T-0001"]
    assert [r["id"] for r in linked_threats(index, ["Web", "DB"], ["T1005.002"])] == ["T-0003", "T-0001", "T-0002"]
    assert linked_threats(index, ["Nowhere"]) == []


@pytest.mark.parametrize("ebios,levels,expected", [
    ("low", ["CRITICAL"], "ebios_lower"),
    ("low", ["HIGH"], "aligned"),
    ("high", ["MEDIUM", "LOW"], "ebios_higher"),
    ("high", ["HIGH"], "aligned"),
    ("medium", ["CRITICAL"], "aligned"),
    ("high", [], "no_threats"),
])
def test_threat_consistency(ebios, levels, expected):
    refs = [{"level": lvl} for lvl in levels]
    assert threat_consistency(ebios, threat_summary(refs)) == expected


def test_build_links_steps_assets_and_risks_to_report_threats():
    tm, paths = web_model_and_paths()
    data = build_ebios_rm(tm, paths, CONTEXT, threats=REPORT_THREATS)
    assert data["threats_linked"] and data["lang"] == "en"
    web = next(a for a in data["workshop1"]["supporting_assets"] if a["name"] == "Web")
    assert (web["threats"], web["threats_max_level"]) == (2, "CRITICAL")
    first = next(o for o in data["workshop4"]["operational_scenarios"] if o["gdaf_id"] == "S1")
    assert first["steps"][0]["threats"] == ["T-0001", "T-0002"]  # T1190 used on Web
    assert first["steps"][1]["threats"] == ["T-0004"]  # threat on the dataflow f2
    risk = next(r for r in data["workshop5"]["risks"] if "T-0003" in r["threats"])
    assert risk["threat_summary"]["max_level"] == "CRITICAL" and risk["consistency"]
    assert set(data["threats"]) == {"T-0001", "T-0002", "T-0003", "T-0004"}


def test_build_without_report_threats_has_no_links():
    tm, paths = web_model_and_paths()
    data = build_ebios_rm(tm, paths, CONTEXT)
    assert not data["threats_linked"] and data["threats"] == {}
    assert all(r["consistency"] == "" for r in data["workshop5"]["risks"])


def test_written_study_links_to_the_main_report(tmp_path):
    from openpyxl import load_workbook

    tm, paths = web_model_and_paths()
    tm.gdaf_scenarios, tm.gdaf_context = paths, CONTEXT
    tm._report_all_detailed_threats = REPORT_THREATS
    (tmp_path / "stride_mitre_report_2026.html").write_text("report", encoding="utf-8")
    out = compliance_report.write_ebios_rm(tm, tmp_path)
    html = Path(out["html"]).read_text(encoding="utf-8")
    assert 'href="../stride_mitre_report_2026.html#T-0001"' in html
    assert "Workshop 5" in html and "does not repeat the risk matrix of the main report" in html
    assert json.loads(Path(out["json"]).read_text(encoding="utf-8"))["threat_report"] == "../stride_mitre_report_2026.html"
    ws = load_workbook(out["xlsx"])["W5 Risks"]
    assert [c.value for c in ws[1]][-3:] == ["Report threats", "Max threat severity", "Consistency"]


def test_written_study_without_main_report_shows_ids_without_links(tmp_path):
    tm, paths = web_model_and_paths()
    tm.gdaf_scenarios, tm.gdaf_context = paths, CONTEXT
    tm._report_all_detailed_threats = REPORT_THREATS
    html = Path(compliance_report.write_ebios_rm(tm, tmp_path)["html"]).read_text(encoding="utf-8")
    assert '<span class="thr sev-critical"' in html and "#T-0001" not in html


def test_english_is_the_default_language():
    from threat_analysis.__main__ import CustomArgumentParser

    with patch.object(sys, "argv", ["secopstm", "--ebios-rm"]):
        args, _ = CustomArgumentParser({}).parse_args()
    assert args.compliance_lang == "en"


def test_main_report_rows_carry_the_threat_id_anchor():
    template = (REPO / "threat_analysis" / "templates" / "report_template.html").read_text(encoding="utf-8")
    assert '{% if threat.id %}id="{{ threat.id }}" {% endif %}class="threat-' in template
    assert "function showThreatFromHash()" in template and 'data-tab="{{ category }}"' in template


def test_risk_threats_start_with_the_scenario_targets():
    index = threat_index(REPORT_THREATS)
    assert [r["id"] for r in linked_threats(index, ["Web", "DB"], focus=["DB"])][0] == "T-0003"
    tm, paths = web_model_and_paths()
    risks = build_ebios_rm(tm, paths, CONTEXT, threats=REPORT_THREATS)["workshop5"]["risks"]
    db_risk = next(r for r in risks if "T-0003" in r["threats"])
    assert db_risk["threats"][0] == "T-0003"
