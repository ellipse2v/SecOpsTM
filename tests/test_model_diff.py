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


"""Tests for threat_analysis.core.model_diff: the threat model diff posted on pull
requests (threats, components, GDAF attack paths, objectives)."""

import json

import pytest

from threat_analysis.core import model_diff
from threat_analysis.core.report_serializer import attack_paths
from threat_analysis.__main__ import diff_threat_reports


def _threat(target, description, level="HIGH", stride="Tampering"):
    return {
        "target": target,
        "stride_category": stride,
        "description": description,
        "severity": {"score": None, "level": level, "formatted_score": None},
    }


def _path(objective, nodes, actor="Attacker", risk="HIGH", score=2.0):
    return {"objective": objective, "actor": actor, "entry_point": nodes[0],
            "target_asset": nodes[-1], "path": nodes, "risk_level": risk, "score": score}


def _report(threats=(), servers=(), dataflows=(), paths=None):
    report = {
        "schema_version": "1.0",
        "model": {"components": {
            "actors": [], "boundaries": [],
            "servers": [{"name": n} for n in servers],
            "dataflows": [{"name": n} for n in dataflows],
        }},
        "threats": list(threats),
    }
    if paths is not None:
        report["gdaf_attack_paths"] = paths
    return report


BASE = _report(
    threats=[_threat("Web", "XSS", "MEDIUM"), _threat("DB", "Weak backups", "LOW")],
    servers=["Web", "DB"],
    dataflows=["WebToDB"],
    paths=[_path("Steal data", ["Web", "DB"])],
)
HEAD = _report(
    threats=[
        _threat("Web", "XSS", "HIGH"),
        _threat("Admin", "Unauthenticated admin panel", "CRITICAL"),
        _threat("Admin", "Brute force", "MEDIUM"),
    ],
    servers=["Web", "DB", "Admin"],
    dataflows=["WebToDB", "AdminToDB"],
    paths=[_path("Steal data", ["Web", "DB"]), _path("Wipe database", ["Admin", "DB"], score=2.6)],
)


class TestDiffReports:
    def test_identical_reports_have_no_changes(self):
        diff = model_diff.diff_reports(BASE, BASE)
        assert diff["has_changes"] is False
        assert "No change" in model_diff.headline(diff)

    def test_threats_components_paths_and_objectives(self):
        diff = model_diff.diff_reports(BASE, HEAD)
        s = diff["summary"]
        assert (s["threats_added"], s["threats_resolved"], s["severity_changes"]) == (2, 1, 1)
        assert s["paths_opened"] == 1 and s["paths_closed"] == 0
        assert diff["objectives"]["newly_reachable"] == ["Wipe database"]
        assert diff["components"]["servers"] == {"added": ["Admin"], "removed": []}
        assert diff["components"]["dataflows"]["added"] == ["AdminToDB"]
        # Most severe first.
        assert [t["description"] for t in diff["threats"]["added"]] == ["Unauthenticated admin panel", "Brute force"]
        assert diff["threats"]["added_by_level"] == {"CRITICAL": 1, "MEDIUM": 1}

    def test_closed_path_and_lost_objective(self):
        diff = model_diff.diff_reports(HEAD, BASE)
        assert diff["summary"]["paths_closed"] == 1
        assert diff["objectives"]["no_longer_reachable"] == ["Wipe database"]
        assert diff["components"]["servers"]["removed"] == ["Admin"]

    def test_same_objective_through_a_new_route_is_a_new_path(self):
        head = _report(paths=[_path("Steal data", ["Web", "Cache", "DB"])])
        base = _report(paths=[_path("Steal data", ["Web", "DB"])])
        diff = model_diff.diff_reports(base, head)
        assert diff["summary"]["paths_opened"] == 1 and diff["summary"]["paths_closed"] == 1
        assert diff["objectives"]["newly_reachable"] == []

    def test_reports_without_paths_or_model_still_diff(self):
        old = {"threats": [_threat("A", "x")]}
        new = {"threats": []}
        diff = model_diff.diff_reports(old, new)
        assert diff["summary"]["threats_resolved"] == 1
        assert diff["components"] == {}

    def test_component_only_change_counts(self):
        diff = model_diff.diff_reports(_report(servers=["A"]), _report(servers=["A", "B"]))
        assert diff["has_changes"] is True
        assert "component change" in model_diff.headline(diff)


class TestRendering:
    def test_headline_names_serious_threats_and_objective(self):
        line = model_diff.headline(model_diff.diff_reports(BASE, HEAD))
        assert "2 new threats (1 CRITICAL)" in line
        assert "1 new attack path toward 'Wipe database'" in line
        assert "1 resolved threat" in line
        assert "Newly reachable objective(s): Wipe database" in line

    def test_markdown_has_paths_threats_and_components(self):
        md = model_diff.render_markdown(model_diff.diff_reports(BASE, HEAD))
        assert "#### Attack paths" in md and "Admin → DB" in md
        assert "🆕 new | CRITICAL | Unauthenticated admin panel | `Admin`" in md
        assert "↕ severity | MEDIUM → HIGH | XSS" in md
        assert "servers added: `Admin`" in md

    def test_markdown_escapes_pipes_and_truncates(self):
        head = _report(threats=[_threat("A|B", "x" * 300)])
        md = model_diff.render_markdown(model_diff.diff_reports(_report(), head))
        assert "A\\|B" in md
        assert "x" * 300 not in md and "…" in md

    def test_markdown_caps_long_lists(self):
        head = _report(threats=[_threat("T", f"threat {i:02d}") for i in range(20)])
        md = model_diff.render_markdown(model_diff.diff_reports(_report(), head), max_items=5)
        assert "… and 15 more" in md

    def test_text_keeps_legacy_sections(self):
        text = model_diff.render_text(model_diff.diff_reports(BASE, HEAD))
        assert "[+] 2 NEW threat(s):" in text
        assert "[-] 1 RESOLVED threat(s):" in text
        assert "XSS → Web: MEDIUM → HIGH" in text
        assert "[+] 1 NEW attack path(s):" in text
        assert "+ servers: Admin" in text


class TestCli:
    def _write(self, tmp_path, name, data):
        p = tmp_path / name
        p.write_text(json.dumps(data), encoding="utf-8")
        return str(p)

    def test_markdown_format(self, tmp_path, capsys):
        rc = diff_threat_reports(self._write(tmp_path, "a.json", BASE), self._write(tmp_path, "b.json", HEAD), "markdown")
        assert rc == 1
        out = capsys.readouterr().out
        assert out.startswith("**This change brings")
        assert "#### Attack paths" in out

    # Exit 1 means "the reports differ": a malformed file must return 2, not a traceback.
    @pytest.mark.parametrize("bad", [[], {"threats": "x"}, {"threats": [1]}, {"threats": [None]}])
    def test_malformed_report_returns_2(self, tmp_path, bad):
        good = self._write(tmp_path, "a.json", BASE)
        broken = self._write(tmp_path, "b.json", bad)
        assert diff_threat_reports(good, broken) == 2
        assert diff_threat_reports(broken, good) == 2

    def test_json_format(self, tmp_path, capsys):
        rc = diff_threat_reports(self._write(tmp_path, "a.json", BASE), self._write(tmp_path, "b.json", BASE), "json")
        assert rc == 0
        assert json.loads(capsys.readouterr().out)["has_changes"] is False


class TestAttackPathExport:
    class _Hop:
        def __init__(self, name):
            self.asset_name = name

    class _Scenario:
        def __init__(self, hops, score=1.234):
            self.objective_name = "Exfiltrate"
            self.actor_name = "APT"
            self.entry_point = "Web"
            self.target_asset = "DB"
            self.hops = hops
            self.risk_level = "HIGH"
            self.path_score = score

    def test_serializes_names_only(self):
        hops = [self._Hop("Web"), self._Hop("DB")]
        paths = attack_paths([self._Scenario(hops), self._Scenario([])])
        assert paths == [{
            "objective": "Exfiltrate", "actor": "APT", "entry_point": "Web", "target_asset": "DB",
            "path": ["Web", "DB"], "risk_level": "HIGH", "score": 1.23,
        }]

    def test_none_and_missing_score(self):
        assert attack_paths(None) == []
        assert attack_paths([self._Scenario([self._Hop("A")], score=None)])[0]["score"] is None
