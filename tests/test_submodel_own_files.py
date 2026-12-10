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

"""Each sub-model of a project is analysed with its own files (BOM/, VEX/,
context/, accepted risks) and its own name, as a single model would be."""

import argparse
from pathlib import Path
from unittest.mock import patch

import pytest

from threat_analysis.core.cve_service import CVEService
from threat_analysis.core.gdaf_engine import GDAFEngine
from threat_analysis.core.mitre_mapping_module import MitreMapping
from threat_analysis.generation.report_generator import ReportGenerator
from threat_analysis.generation.report_project import _project_model_label
from threat_analysis.generation.report_scoring import _get_bom_loader
from threat_analysis.severity_calculator_module import SeverityCalculator

MAIN = """# Shop
## Boundaries
- **Internet**: isTrusted=False
- **Inside**: isTrusted=True

## Actors
- **Customer**: boundary=Internet, isTrusted=False

## Servers
- **Front**: boundary=Inside, type=web-server, submodel=./front/model.md

## Dataflows
- **Browse**: from=Customer, to=Front, protocol=HTTPS, is_encrypted=True
"""

FRONT = """# Front
## Boundaries
- **Front Zone**: isTrusted=True

## Servers
- **Web**: boundary="Front Zone", type=web-server
- **Cache**: boundary="Front Zone", type=cache
- **Back**: boundary="Front Zone", type=app_server, submodel=./back/model.md

## Dataflows
- **WebToCache**: from=Web, to=Cache, protocol=TCP
- **WebToBack**: from=Web, to=Back, protocol=HTTPS, is_encrypted=True
"""

BACK = """# Back
## Boundaries
- **Back Zone**: isTrusted=True

## Servers
- **Api**: boundary="Back Zone", type=app_server
- **Db**: boundary="Back Zone", type=database

## Dataflows
- **ApiToDb**: from=Api, to=Db, protocol=TCP
"""

WEB_BOM = """asset: Web
known_cves:
  - CVE-2021-41773
detection_level: high
"""

_PYTM_ARGS = argparse.Namespace(debug=False, sqldump=None, dfd=None, report=None, exclude=None,
                                seq=None, list=None, colormap=None, describe=None,
                                list_elements=None, json=None, levels=None, stale_days=None)


@pytest.fixture(scope="module")
def project(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("shop")
    root = tmp / "shop"
    (root / "front" / "BOM").mkdir(parents=True)
    (root / "front" / "back").mkdir()
    (root / "main.md").write_text(MAIN, encoding="utf-8")
    (root / "front" / "model.md").write_text(FRONT, encoding="utf-8")
    (root / "front" / "BOM" / "web.yaml").write_text(WEB_BOM, encoding="utf-8")
    (root / "front" / "back" / "model.md").write_text(BACK, encoding="utf-8")
    cve_file = tmp / "cve_definitions.yml"
    cve_file.touch()
    with patch("pytm.pytm.get_args", return_value=_PYTM_ARGS):
        generator = ReportGenerator(SeverityCalculator(), MitreMapping(),
                                    cve_service=CVEService(tmp, cve_file))
        main = generator.generate_project_reports(root, tmp / "out")
    return root, main, tmp / "out"


def _sub(main, name):
    return next(m for m in main.sub_models if m.tm.name == name)


def test_sub_models_are_named_by_their_folder(project):
    _root, main, _out = project
    assert sorted(m.tm.name for m in main.sub_models) == ["front", "front/back"]


def test_output_files_keep_the_file_stem_that_links_point_to(project):
    _root, _main, out = project
    for folder in (out / "front", out / "front" / "back"):
        assert (folder / "model_diagram.html").is_file()
        assert (folder / "model_threat_report.html").is_file()


def test_sub_model_reads_the_bom_next_to_its_file(project):
    root, main, _out = project
    front = _sub(main, "front")
    assert Path(front._model_file_path) == root / "front" / "model.md"
    bom = _get_bom_loader(front)
    assert bom and bom.get("Web")["known_cves"] == ["CVE-2021-41773"]


def test_gdaf_uses_the_bom_of_the_sub_model_that_declares_the_node(project):
    _root, main, _out = project
    with patch("pytm.pytm.get_args", return_value=_PYTM_ARGS):
        engine = GDAFEngine(main, None, extra_models=main.sub_models)
        graph = engine._build_graph()
    assert graph["Web"]["cve_count"] == 1
    assert graph["Web"]["detection_coverage"] > 0
    assert "cve_count" not in graph["Cache"]
    assert all("_model_id" not in node for node in graph.values())


def test_label_outside_the_project_falls_back_to_the_folder(tmp_path):
    assert _project_model_label(tmp_path / "x" / "model.md", tmp_path / "other") == "x"
    assert _project_model_label(tmp_path / "x" / "edge.md", tmp_path) == "x/edge"
