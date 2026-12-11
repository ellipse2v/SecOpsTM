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


"""Pinning a multi-level project demo (tooling/build_demo_site.py)."""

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
