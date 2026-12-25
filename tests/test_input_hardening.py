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

"""Regression tests for the input hardening of the web server, the project
generator, the validator and the AI provider key lookup."""

import argparse
import json
from pathlib import Path
from unittest.mock import patch

import pytest

import threat_analysis.server.server as _server_module
from threat_analysis.server.server import app
from threat_analysis.utils import api_key_from_env
from threat_analysis.validate import ThreatModelValidator


@pytest.fixture
def client(monkeypatch):
    app.config["TESTING"] = True
    _server_module.initial_model_file_path = None
    monkeypatch.delenv("SECOPSTM_REQUIRE_AUTH", raising=False)
    monkeypatch.delenv("SECOPSTM_WORKSPACES_DIR", raising=False)
    with app.test_client() as c:
        yield c


# --- Host check on every method (DNS rebinding) ------------------------------

@pytest.mark.parametrize("route", ["/", "/simple", "/api/models"])
def test_get_with_foreign_host_is_rejected(client, route):
    response = client.get(route, headers={"Host": "attacker.example:5000"})
    assert response.status_code == 403


def test_get_with_loopback_host_is_served(client):
    assert client.get("/", headers={"Host": "127.0.0.1:5000"}).status_code == 200


# --- /api/load_model serves model files only ---------------------------------

def test_load_model_refuses_non_markdown_file_in_active_project(client, tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "main.md").write_text("# Model")
    secret = project / "id_rsa"
    secret.write_text("PRIVATE KEY")
    with client.session_transaction() as sess:
        sess["project_path"] = str(project)
    response = client.post("/api/load_model", data=json.dumps({"model_path": str(secret)}),
                           content_type="application/json")
    assert response.status_code == 400
    assert b"PRIVATE KEY" not in response.data


# --- /api/set_project_path when reachable from other machines -----------------

def test_set_project_path_refused_when_exposed_without_auth(client, tmp_path, monkeypatch):
    monkeypatch.setenv("FLASK_HOST", "0.0.0.0")
    response = client.post("/api/set_project_path", data=json.dumps({"path": str(tmp_path)}),
                           content_type="application/json", headers={"Host": "localhost"})
    assert response.status_code == 403


def test_set_project_path_allowed_when_exposed_with_workspaces_dir(client, tmp_path, monkeypatch):
    monkeypatch.setenv("FLASK_HOST", "0.0.0.0")
    monkeypatch.setenv("SECOPSTM_WORKSPACES_DIR", str(tmp_path))
    project = tmp_path / "alice"
    project.mkdir()
    response = client.post("/api/set_project_path", data=json.dumps({"path": str(project)}),
                           content_type="application/json", headers={"Host": "localhost"})
    assert response.status_code == 200


# --- /api/load_metadata resolves symlinks ------------------------------------

def test_load_metadata_rejects_symlink_out_of_output_dir(client, tmp_path):
    output_dir = tmp_path / "output"
    output_dir.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text('{"secret": 1}')
    (output_dir / "link.json").symlink_to(outside)
    with patch("threat_analysis.server.server.config.OUTPUT_BASE_DIR", str(output_dir)):
        response = client.post("/api/load_metadata",
                               data=json.dumps({"metadata_path": str(output_dir / "link.json")}),
                               content_type="application/json")
    assert response.status_code == 400


# --- api_key_env must name an API key variable --------------------------------

def test_api_key_from_env_reads_api_key_variables(monkeypatch):
    monkeypatch.setenv("NVIDIA_NIM_API_KEY", "nim")
    assert api_key_from_env("NVIDIA_NIM_API_KEY") == "nim"


@pytest.mark.parametrize("name", ["GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "HOME", "api_key"])
def test_api_key_from_env_ignores_other_variables(monkeypatch, name):
    monkeypatch.setenv(name, "secret")
    assert api_key_from_env(name) is None


# --- validate: bom_directory stays inside the model --------------------------

def test_validate_rejects_bom_directory_outside_model(tmp_path):
    model_dir = tmp_path / "model"
    model_dir.mkdir()
    (tmp_path / "elsewhere").mkdir()
    (model_dir / "model.md").write_text(
        "# Threat Model: T\n\n## Context\n- bom_directory: ../elsewhere\n\n"
        "## Servers\n- **Web**: type=web-server\n"
    )
    validator = ThreatModelValidator(str(model_dir))
    validator.run()
    assert any("outside the model directory" in r.message for r in validator.results if not r.passed)


# --- project mode: absolute submodel= path stays under output/ ---------------

def test_absolute_submodel_path_writes_under_output_dir(tmp_path):
    from threat_analysis.core.cve_service import CVEService
    from threat_analysis.core.mitre_mapping_module import MitreMapping
    from threat_analysis.generation.report_generator import ReportGenerator
    from threat_analysis.severity_calculator_module import SeverityCalculator

    project = tmp_path / "project"
    output = tmp_path / "output"
    outside = tmp_path / "outside"
    project.mkdir()
    output.mkdir()
    # submodel=/<tmp>/outside/sub/model.md: safe_join reads it inside the project,
    # so the file exists at project/<tmp>/outside/sub/model.md.
    abs_sub = outside / "sub" / "model.md"
    mirrored = project / str(abs_sub).lstrip("/")
    mirrored.parent.mkdir(parents=True)
    mirrored.write_text("## Servers\n- **WebServer**:\n")
    (project / "main.md").write_text(f"## Servers\n- **WebApp**: submodel={abs_sub}\n")
    cve_defs = project / "cve_definitions.yml"
    cve_defs.touch()

    def fake_svg(dot_code, output_file, format):
        Path(output_file).write_text("<svg></svg>")
        return str(output_file)

    with patch("pytm.pytm.get_args") as get_args, \
         patch("threat_analysis.generation.diagram_generator.DiagramGenerator.generate_diagram_from_dot",
               side_effect=fake_svg), \
         patch("threat_analysis.generation.diagram_generator.DiagramGenerator.add_links_to_svg",
               return_value="<svg></svg>"):
        get_args.return_value = argparse.Namespace(
            debug=False, sqldump=None, dfd=None, report=None, exclude=None, seq=None, list=None,
            colormap=None, describe=None, list_elements=None, json=None, levels=None, stale_days=None)
        generator = ReportGenerator(SeverityCalculator(), MitreMapping(),
                                    cve_service=CVEService(tmp_path, cve_defs))
        generator.generate_project_reports(project, output)

    assert not outside.exists()
    assert (output / str(abs_sub.parent).lstrip("/") / "model_diagram.html").exists()
