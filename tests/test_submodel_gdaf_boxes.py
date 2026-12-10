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

"""GDAF and the global report in a multi-level project: submodel= boxes are not
hosts, components with the same name in two sub-models stay apart, a sub-model
referenced twice is analysed once, and sub-model contexts add their objectives."""

import argparse
from pathlib import Path
from unittest.mock import patch

import pytest

from threat_analysis.core.cve_service import CVEService
from threat_analysis.core.gdaf_engine import GDAFEngine
from threat_analysis.core.mitre_mapping_module import MitreMapping
from threat_analysis.core.model_factory import create_threat_model
from threat_analysis.generation.report_generator import ReportGenerator
from threat_analysis.severity_calculator_module import SeverityCalculator

_PYTM_ARGS = argparse.Namespace(debug=False, sqldump=None, dfd=None, report=None, exclude=None,
                                seq=None, list=None, colormap=None, describe=None,
                                list_elements=None, json=None, levels=None, stale_days=None)

MAIN = """# Shop
## Boundaries
- **Internet**: isTrusted=False
- **Inside**: isTrusted=True

## Actors
- **Customer**: boundary=Internet, isTrusted=False

## Servers
- **Front**: boundary=Inside, type=web-server, submodel=./front/model.md
- **Gateway**: boundary=Inside, type=api-gateway, submodel=./gateway/model.md
- **Data**: boundary=Inside, type=database, submodel=./data/model.md

## Dataflows
- **Browse**: from=Customer, to=Front, protocol=HTTPS, is_encrypted=True
- **FrontToGateway**: from=Front, to=Gateway, protocol=HTTPS, is_encrypted=True
- **GatewayToData**: from=Gateway, to=Data, to_component="Vault/Keys", protocol=TCP
"""

# Both front and gateway have a "LoadBalancer"; only the gateway's talks to Instance.
FRONT = """# Front
## Boundaries
- **Front Zone**: isTrusted=True

## Servers
- **LoadBalancer**: boundary="Front Zone", type=load-balancer
- **WebServer**: boundary="Front Zone", type=web-server

## Dataflows
- **LbToWeb**: from=LoadBalancer, to=WebServer, protocol=HTTP
"""

GATEWAY = """# Gateway
## Boundaries
- **Gateway Zone**: isTrusted=True

## Servers
- **LoadBalancer**: boundary="Gateway Zone", type=load-balancer
- **Instance**: boundary="Gateway Zone", type=app-server

## Dataflows
- **LbToInstance**: from=LoadBalancer, to=Instance, protocol=HTTP
"""

DATA = """# Data
## Boundaries
- **Data Zone**: isTrusted=True

## Servers
- **Replica**: boundary="Data Zone", type=database
- **Vault**: boundary="Data Zone", type=database, submodel=./vault/model.md

## Dataflows
- **ReplicaToVault**: from=Replica, to=Vault, protocol=TCP
"""

VAULT = """# Vault
## Boundaries
- **Vault Zone**: isTrusted=True

## Servers
- **Hsm**: boundary="Vault Zone", type=server
- **Keys**: boundary="Vault Zone", type=database

## Dataflows
- **HsmToKeys**: from=Hsm, to=Keys, protocol=TCP
"""


@pytest.fixture(autouse=True)
def _pytm_cli_args():
    with patch("pytm.pytm.get_args", return_value=_PYTM_ARGS):
        yield


def _model(md, name):
    return create_threat_model(md, name, name, cve_service=None, validate=False)


def _box(parent, name, sub):
    next(s for s in parent.servers if s["name"] == name)["_submodel_tm"] = sub


@pytest.fixture
def graph():
    main, front, gateway = _model(MAIN, "main"), _model(FRONT, "front"), _model(GATEWAY, "gateway")
    data, vault = _model(DATA, "data"), _model(VAULT, "vault")
    _box(main, "Front", front)
    _box(main, "Gateway", gateway)
    _box(main, "Data", data)
    _box(data, "Vault", vault)
    engine = GDAFEngine(main, None, extra_models=[front, gateway, data, vault])
    return engine, engine._build_graph()


def _targets(graph, name):
    return {e["target"] for e in graph[name]["edges"]}


def test_homonyms_of_two_sub_models_stay_two_nodes(graph):
    _engine, g = graph
    assert "LoadBalancer" in g and "LoadBalancer (gateway)" in g
    assert _targets(g, "LoadBalancer") == {"WebServer"}  # no phantom route to Instance
    assert _targets(g, "LoadBalancer (gateway)") == {"Instance"}


def test_boxes_are_replaced_by_their_components(graph):
    _engine, g = graph
    assert _targets(g, "Customer") == {"LoadBalancer"}
    # The front's exit reaches the gateway's entry with the real flow's attributes.
    edge = next(e for e in g["WebServer"]["edges"] if e["target"] == "LoadBalancer (gateway)")
    assert edge["protocol"] == "https" and edge["is_encrypted"]
    for box in ("Front", "Gateway", "Data", "Vault"):
        assert g[box]["edges"] == [] and g[box]["submodel_box"]
    assert not any(e["target"] in {"Front", "Gateway", "Data", "Vault"}
                   for node in g.values() for e in node["edges"])


def test_named_component_goes_down_two_levels(graph):
    _engine, g = graph
    assert _targets(g, "Instance") == {"Keys"}


def test_a_box_is_never_an_objective_target(graph):
    engine, _g = graph
    engine.context = {
        "attack_objectives": [{"id": "OBJ-DB", "name": "db", "target_types": ["database"],
                               "mitre_final_tactic": "exfiltration"}],
        "threat_actors": [{"id": "TA-X", "name": "x", "objectives": ["OBJ-DB"],
                           "entry_preference": "internet-facing"}],
    }
    finals = {s.hops[-1].asset_name for s in engine.run() if s.hops}
    assert finals and not finals & {"Data", "Vault"}


SHARED_MAIN = """# Plant
## Boundaries
- **Plant**: isTrusted=True

## Actors
- **Operator**: boundary=Plant, isTrusted=True

## Servers
- **Cluster**: boundary=Plant, type=database, submodel=./db/model.md
- **Backend**: boundary=Plant, type=app-server, submodel=./backend/model.md

## Dataflows
- **OperatorToBackend**: from=Operator, to=Backend, protocol=HTTPS, is_encrypted=True
- **BackendToCluster**: from=Backend, to=Cluster, protocol=TCP
"""

SHARED_BACKEND = """# Backend
## Boundaries
- **App**: isTrusted=True

## Servers
- **Api**: boundary=App, type=app-server
- **Store**: boundary=App, type=database, submodel=../db/model.md

## Dataflows
- **ApiToStore**: from=Api, to=Store, protocol=TCP
"""

SHARED_DB = """# Db
## Boundaries
- **Db Zone**: isTrusted=True

## Servers
- **Primary**: boundary="Db Zone", type=database
- **Standby**: boundary="Db Zone", type=database

## Dataflows
- **Replication**: from=Primary, to=Standby, protocol=TCP
"""

DB_CONTEXT = """attack_objectives:
  - id: OBJ-STANDBY
    name: Standby theft
    target_asset_names: [Standby]
    mitre_final_tactic: exfiltration
threat_actors:
  - id: TA-OPERATOR
    name: Rogue operator
    objectives: [OBJ-STANDBY]
    entry_preference: insider
"""


@pytest.fixture(scope="module")
def shared_project(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("shared")
    root = tmp / "plant"
    (root / "db" / "context").mkdir(parents=True)
    (root / "backend").mkdir()
    (root / "main.md").write_text(SHARED_MAIN, encoding="utf-8")
    (root / "backend" / "model.md").write_text(SHARED_BACKEND, encoding="utf-8")
    (root / "db" / "model.md").write_text(SHARED_DB, encoding="utf-8")
    (root / "db" / "context" / "db.yaml").write_text(DB_CONTEXT, encoding="utf-8")
    cve_file = tmp / "cve_definitions.yml"
    cve_file.touch()
    with patch("pytm.pytm.get_args", return_value=_PYTM_ARGS):
        generator = ReportGenerator(SeverityCalculator(), MitreMapping(),
                                    cve_service=CVEService(tmp, cve_file))
        main = generator.generate_project_reports(root, tmp / "out")
    return main


def test_sub_model_referenced_twice_is_analysed_once(shared_project):
    names = [m.tm.name for m in shared_project.sub_models]
    assert sorted(names) == ["backend", "db"]
    backend = next(m for m in shared_project.sub_models if m.tm.name == "backend")
    db = next(m for m in shared_project.sub_models if m.tm.name == "db")
    store = next(s for s in backend.servers if s["name"] == "Store")
    assert store["_submodel_tm"] is db


def test_sub_model_context_adds_its_objectives(shared_project):
    # main.md has no context/: the database's own context drives GDAF.
    scenarios = getattr(shared_project, "gdaf_scenarios", []) or []
    assert any(s.objective_id == "OBJ-STANDBY" for s in scenarios)
