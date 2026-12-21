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


"""Pinning demos and publishing their extra deliverables (tooling/build_demo_site.py)."""

import importlib.util
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("build_demo_site", REPO_ROOT / "tooling" / "build_demo_site.py")
site = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(site)

SLUG = "control-tower-multilevel"


def _fake_project_run(run_dir: Path) -> Path:
    tree = run_dir / "control_tower"
    for rel in ("main_diagram.html", "global_threat_report.html", "main.md", "main.svg",
                "tower/model_diagram.html", "tower/equipment_room/model_threat_report.html",
                "static/js/lib/mxgraph.min.js", "gdaf/OBJ-1/flow.afb", "debug/graphviz_output.json"):
        path = tree / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(rel, encoding="utf-8")
    return tree


@pytest.fixture
def pinned_root(tmp_path, monkeypatch):
    monkeypatch.setattr(site, "PINNED_DIR", tmp_path / "docs" / "demo")
    monkeypatch.setattr(site, "REPO_ROOT", tmp_path)
    return tmp_path / "docs" / "demo"


def test_a_project_run_is_pinned_with_its_pages_only(tmp_path, pinned_root):
    _fake_project_run(tmp_path / "run")
    site.import_run(SLUG, tmp_path / "run")
    pinned = sorted(p.relative_to(pinned_root / SLUG).as_posix()
                    for p in (pinned_root / SLUG).rglob("*") if p.is_file())
    assert pinned == ["global_threat_report.html", "main.md", "main_diagram.html",
                      "tower/equipment_room/model_threat_report.html", "tower/model_diagram.html"]
    assert site.pinned_dir(site._demo(SLUG)) == pinned_root / SLUG


def test_a_pinned_project_is_published_without_running_the_analysis(tmp_path, pinned_root, monkeypatch):
    _fake_project_run(tmp_path / "run")
    site.import_run(SLUG, tmp_path / "run" / "control_tower")
    monkeypatch.setattr(site.subprocess, "run", lambda *a, **k: pytest.fail("the project was regenerated"))
    site.build_demo(site._demo(SLUG), tmp_path / "site")
    assert (tmp_path / "site" / SLUG / "tower" / "model_diagram.html").is_file()


def test_an_unpinned_project_has_no_pinned_folder(pinned_root):
    assert site.pinned_dir(site._demo(SLUG)) is None


def test_importing_a_folder_without_the_project_pages_fails(tmp_path, pinned_root):
    (tmp_path / "empty").mkdir()
    with pytest.raises(SystemExit):
        site.import_run(SLUG, tmp_path / "empty")


# --- Extra deliverables (EBIOS RM, SPARTA, Attack Flow) of a demo with "flags" ---

SAT = "satellite-ground-segment"


def _fake_flagged_run(run_dir: Path) -> Path:
    files = {
        "stride_mitre_report_x.html": "report", "tm_diagram_x.html": "diagram",
        "compliance/ebios_rm.html": "ebios", "compliance/ebios_rm.xlsx": "xlsx",
        "compliance/sparta_report.html": "sparta", "compliance/ebios_rm.json": "{}",
        "Sat_stix_attack_flow.json": "{}",
        "gdaf/obj-a/actor_GDAF-1.afb": "low", "gdaf/obj-a/actor_GDAF-2.afb": "high",
        "gdaf/obj-b/actor_GDAF-3.afb": "only",
        "gdaf/gdaf_summary.json": (
            '{"scenarios": ['
            '{"scenario_id": "GDAF-1", "objective": "Obj A", "actor": "X", "entry_point": "E", "target": "T",'
            ' "path_score": 1.0, "risk_level": "LOW", "techniques": []},'
            '{"scenario_id": "GDAF-2", "objective": "Obj A", "actor": "X", "entry_point": "E", "target": "T",'
            ' "path_score": 5.0, "risk_level": "HIGH", "techniques": [{"tech_id": "T1", "tech_name": "N"}]},'
            '{"scenario_id": "GDAF-3", "objective": "Obj B / Ground", "actor": "Y", "entry_point": "E", "target": "T",'
            ' "path_score": 2.0, "risk_level": "MEDIUM", "techniques": []}]}'),
    }
    for rel, text in files.items():
        path = run_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return run_dir


def test_the_satellite_demo_asks_for_the_extra_deliverables():
    assert {"--ebios-rm", "--sparta", "--attack-flow"} <= set(site._demo(SAT)["flags"])


def test_extras_publish_compliance_and_every_flow_best_first(tmp_path, pinned_root):
    _fake_flagged_run(tmp_path / "run")
    site.import_run(SAT, tmp_path / "run")
    dest = pinned_root / SAT
    published = sorted(p.relative_to(dest).as_posix() for p in dest.rglob("*") if p.is_file())
    assert published == ["attack-flow/attack_flow_stix.json", "attack-flow/index.html",
                         "attack-flow/obj-a-2.afb", "attack-flow/obj-a.afb", "attack-flow/obj-b-ground.afb",
                         "compliance/ebios_rm.html", "compliance/ebios_rm.xlsx",
                         "compliance/sparta_report.html", "diagram.html", "report.html"]
    assert (dest / "attack-flow" / "obj-a.afb").read_text() == "high"
    assert (dest / "attack-flow" / "obj-a-2.afb").read_text() == "low"
    index = (dest / "attack-flow" / "index.html").read_text()
    assert "attack-flow/ui/?src=https%3A%2F%2Fellipse2v.github.io%2FSecOpsTM%2Fsatellite-ground-segment" in index


def test_a_pinned_demo_keeps_its_extras_and_the_card_links_them(tmp_path, pinned_root, monkeypatch):
    _fake_flagged_run(tmp_path / "run")
    site.import_run(SAT, tmp_path / "run")
    model = tmp_path / site._demo(SAT)["model"]
    model.parent.mkdir(parents=True, exist_ok=True)
    model.write_text("# model", encoding="utf-8")
    monkeypatch.setattr(site.subprocess, "run", lambda *a, **k: pytest.fail("the demo was regenerated"))
    out = tmp_path / "site"
    site.build_demo(site._demo(SAT), out)
    assert (out / SAT / "compliance" / "ebios_rm.xlsx").is_file()
    assert (out / SAT / "attack-flow" / "index.html").is_file()
    monkeypatch.setattr(site, "DEMOS", [site._demo(SAT)])
    (tmp_path / "docs" / "images").mkdir(parents=True)
    (tmp_path / "docs" / "images" / "logo.svg").write_text("<svg/>", encoding="utf-8")
    site.render_index(out)
    index = (out / "index.html").read_text()
    for href in ("compliance/ebios_rm.html", "compliance/ebios_rm.xlsx",
                 "compliance/sparta_report.html", "attack-flow/index.html"):
        assert f'href="{SAT}/{href}"' in index


def test_ebios_threat_links_point_at_the_published_report(tmp_path, pinned_root):
    run = _fake_flagged_run(tmp_path / "run")
    (run / "compliance" / "ebios_rm.html").write_text(
        '<a href="../stride_mitre_report_x.html#T-0001">T-0001</a>', encoding="utf-8")
    site.import_run(SAT, run)
    html = (pinned_root / SAT / "compliance" / "ebios_rm.html").read_text(encoding="utf-8")
    assert html == '<a href="../report.html#T-0001">T-0001</a>'
