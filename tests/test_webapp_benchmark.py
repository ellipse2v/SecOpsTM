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

"""AzureGoat / VulnBank benchmark (Adamov et al. 2026), Juice Shop held out, OWASP rules and pytm threat library."""

import re
import sys

import pytest

from threat_analysis.core.model_parser import ModelParser
from threat_analysis.core.models_module import ThreatModel
from threat_analysis.threat_rules import THREAT_RULES
from threat_analysis.web_app_rules import WEB_APP_SERVER_RULES
from tooling.eval import webapp_benchmark as bench

CASES = ["azuregoat", "juiceshop", "vulnbank"]
SOURCES = {"azuregoat": "2605.23695", "vulnbank": "2605.23695", "juiceshop": "juice-shop/juice-shop"}


@pytest.mark.parametrize("case", CASES)
def test_ground_truth_is_sourced_and_well_formed(case):
    text = (bench.FIXTURES / case / "ground_truth.yaml").read_text(encoding="utf-8")
    assert text.startswith("# Sources:") and SOURCES[case] in text
    truth = bench.load_ground_truth(bench.FIXTURES / case)
    model = bench.REPO_ROOT / truth["model"]
    assert model.exists() and model.parent.parent.name == "threatModel_Template"
    assert model.read_text(encoding="utf-8").startswith("<!--\nSources:")
    names = bench.element_names(model)
    ids = [v["id"] for v in truth["vulnerabilities"]]
    assert len(ids) == len(set(ids))
    for v in truth["vulnerabilities"]:
        assert v["match"] or v["capec"], v["id"]
        for p in bench.flatten(v["match"]):
            re.compile(p)
        assert set(v["components"]) <= names, (v["id"], set(v["components"]) - names)


def test_ground_truth_sizes_match_the_sources():
    azure = bench.load_ground_truth(bench.FIXTURES / "azuregoat")
    assert len(azure["vulnerabilities"]) == 7  # paper Table II
    bank = bench.load_ground_truth(bench.FIXTURES / "vulnbank")
    assert len(bank["vulnerabilities"]) == 80  # README "Implemented Vulnerabilities"
    assert sum(v["category"] == "AI Customer Support" for v in bank["vulnerabilities"]) == 10
    juice = bench.load_ground_truth(bench.FIXTURES / "juiceshop")
    assert juice["held_out"] is False  # rules written for it on 2026-12-10
    assert len(juice["vulnerabilities"]) == 106  # 118 challenges of v20.5.0 minus 12 out of scope
    assert len({v["category"] for v in juice["vulnerabilities"]}) == 15


def test_nested_pattern_lists_are_flattened():
    entry = {"components": [], "match": [["sql injection"], "csrf"], "capec": []}
    assert bench.flatten(entry["match"]) == ["sql injection", "csrf"]
    assert bench.covering_threat(entry, [_threat("App", "CSRF on App")])


def test_precision_counts_threats_that_cover_something():
    truth = {"case": "c", "title": "t", "vulnerabilities": [
        {"id": "1", "title": "a", "components": [], "match": ["xss"], "capec": []}]}
    result = bench.score_case(truth, [_threat("App", "XSS in App"), _threat("App", "Flood of App")])
    assert (result.useful, result.threats, result.precision) == (1, 2, 0.5)


def _threat(target, description, capecs=()):
    return {"target": target, "description": description, "mitre_techniques": [],
            "capecs": [{"capec_id": c} for c in capecs]}


def test_match_needs_the_right_component_and_concept():
    entry = {"components": ["App"], "match": ["cross.site scripting"], "capec": ["CAPEC-63"]}
    assert bench.covering_threat(entry, [_threat("Other", "Cross-site scripting in Other")]) is None
    assert bench.covering_threat(entry, [_threat("App", "Flood of App")]) is None
    assert bench.covering_threat(entry, [_threat("App", "Cross-site scripting in App")])
    assert bench.covering_threat(entry, [_threat("App", "Something", ["CAPEC-63"])])


def test_element_names_do_not_count_as_concepts():
    entry = {"components": ["Agent to Database"], "match": ["(ai|agent) .*database"], "capec": []}
    threat = _threat("Agent to Database", "Credentials from AI Support Agent to PostgreSQL Database sent in clear")
    names = {"AI Support Agent", "PostgreSQL Database", "Agent to Database"}
    assert bench.covering_threat(entry, [threat]) is not None
    assert bench.covering_threat(entry, [threat], names) is None


def test_score_counts_per_category():
    truth = {"case": "c", "title": "t", "vulnerabilities": [
        {"id": "1", "title": "a", "category": "X", "components": [], "match": ["xss"], "capec": []},
        {"id": "2", "title": "b", "category": "Y", "components": [], "match": ["csrf"], "capec": []},
    ]}
    result = bench.score_case(truth, [_threat("App", "XSS in App")])
    assert (result.found, result.expected) == (1, 2)
    assert result.per_category == {"X": [1, 1], "Y": [0, 1]}


def test_owasp_rules_only_target_application_components():
    types = {r["conditions"]["type"] for r in WEB_APP_SERVER_RULES}
    assert types == {"web-server", "app-server", "faas", "client-browser", "file-server",
                     "payment-gateway", "llm-app", "api-gateway", "database"}
    for r in WEB_APP_SERVER_RULES:
        if r["conditions"]["type"] in ("web-server", "app-server", "faas", "api-gateway"):
            assert r["conditions"]["exposed"] is True
        if r["conditions"]["type"] in ("api-gateway", "database"):
            assert "mentions" in r["conditions"]  # only when the model says the feature exists
    assert all(r in THREAT_RULES["servers"] for r in WEB_APP_SERVER_RULES)


def test_pytm_threat_library_produces_findings(monkeypatch):
    """The pytm threat library is opt-in: tm.process() only resolves it when the pytm CLI asks
    for a report, so SecOpsTM resolves it itself when SECOPSTM_PYTM_LIBRARY=true."""
    monkeypatch.setenv("SECOPSTM_PYTM_LIBRARY", "true")
    monkeypatch.setattr(sys, "argv", [sys.argv[0]])  # pytm parses sys.argv in process()
    tm = ThreatModel("pytm findings", "")
    ModelParser(tm, tm.mitre_mapper).parse_markdown(
        "## Boundaries\n- **Net**: isTrusted=False\n- **App Zone**: isTrusted=True\n"
        "## Actors\n- **User**: boundary=\"Net\"\n"
        "## Servers\n- **Web**: boundary=\"App Zone\", type=web-server\n"
        "## Dataflows\n- **Browse**: from=\"User\", to=\"Web\", protocol=HTTP\n")
    tm.process_threats()
    assert tm.tm.findings
    assert any("XSS" in str(getattr(f, "description", "")) for f in tm.tm.findings)
    assert len(tm.threats_raw) > len(tm._apply_custom_threats())


# Baseline without LLM (AzureGoat and VulnBank 2026-12-06, Juice Shop 2026-12-10: 78 held out,
# 106 once rules were written for its missing families). Raise as rules land.
FLOORS = {"azuregoat": 7, "juiceshop": 106, "vulnbank": 72}


@pytest.mark.parametrize("case", CASES)
def test_regression_floor(case, monkeypatch):
    monkeypatch.setattr(sys, "argv", [sys.argv[0]])
    result = bench.run_case(bench.FIXTURES / case, use_ai=False)
    assert result.found >= FLOORS[case]


def _threats_of(model_md: str):
    tm = ThreatModel("mentions", "")
    ModelParser(tm, tm.mitre_mapper).parse_markdown(model_md)
    tm.process_threats()
    return [threat.description for threat, _target in tm._apply_custom_threats()]


def _web_model(description: str) -> str:
    return ("## Boundaries\n- **Net**: isTrusted=False\n- **App Zone**: isTrusted=True\n"
            "## Actors\n- **User**: boundary=\"Net\"\n"
            f"## Servers\n- **Web**: boundary=\"App Zone\", type=web-server, internet_facing=True, description=\"{description}\"\n"
            "## Dataflows\n- **Browse**: from=\"User\", to=\"Web\", protocol=HTTPS, is_encrypted=True\n")


def test_feature_rules_fire_only_when_the_model_mentions_the_feature(monkeypatch):
    monkeypatch.setattr(sys, "argv", [sys.argv[0]])
    plain = " ".join(_threats_of(_web_model("Shop front end")))
    assert "XML external entities" not in plain and "Open redirect" not in plain
    assert "Broken function level authorization" in plain  # OWASP checklist items stay generic
    rich = " ".join(_threats_of(_web_model("Parses XML uploads, has a redirect endpoint and TOTP 2FA")))
    for title in ("XML external entities", "Open redirect", "Weak two-factor authentication"):
        assert title in rich


def test_reverse_proxy_gets_no_application_checklist(monkeypatch):
    monkeypatch.setattr(sys, "argv", [sys.argv[0]])
    text = " ".join(_threats_of(_web_model("Nginx reverse proxy in front of the app")))
    assert "Broken function level authorization" not in text
    assert "Permissive cross-origin policy" not in text


def test_in_process_and_file_flows_are_not_intercepted(monkeypatch):
    monkeypatch.setattr(sys, "argv", [sys.argv[0]])
    model = ("## Boundaries\n- **Box**: isTrusted=True\n"
             "## Servers\n- **App**: boundary=\"Box\", type=default\n- **Disk**: boundary=\"Box\", type=file-server\n"
             "## Dataflows\n- **Write**: from=\"App\", to=\"Disk\", protocol=File, is_encrypted=False\n"
             "- **Call**: from=\"App\", to=\"Disk\", protocol=In-process, is_encrypted=False\n")
    assert not [d for d in _threats_of(model) if "Man-in-the-Middle" in d]
