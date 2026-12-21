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

"""Actors of a parent model reach the sub-models below it (any depth)."""

import argparse
from pathlib import Path
from unittest.mock import patch

import pytest

from threat_analysis.core.cve_service import CVEService
from threat_analysis.core.gdaf_engine import GDAFEngine
from threat_analysis.core.mitre_mapping_module import MitreMapping
from threat_analysis.core.model_factory import create_threat_model
from threat_analysis.core.submodel_inheritance import (
    actors_reaching,
    entry_components,
    inherit_parent_actors,
)
from threat_analysis.generation.report_generator import ReportGenerator
from threat_analysis.severity_calculator_module import SeverityCalculator

MAIN = """# Plant
## Boundaries
- **Internet**: isTrusted=False
- **Plant**: isTrusted=True

## Actors
- **Field Engineer**: boundary=Internet, isTrusted=False, authenticity=credentials

## Servers
- **SiteGateway**: boundary=Plant, type=firewall, submodel=./site/model.md
- **Historian**: boundary=Plant, type=database

## Data
- **Maintenance Session**: classification=RESTRICTED

## Dataflows
- **EngineerToSite**: from="Field Engineer", to=SiteGateway, protocol=SSH, authentication=credentials, data="Maintenance Session"
- **SiteToHistorian**: from=SiteGateway, to=Historian, protocol=HTTPS
"""

SITE = """# Site
## Boundaries
- **Site LAN**: isTrusted=True

## Servers
- **SiteRouter**: boundary="Site LAN", type=router
- **ControlCell**: boundary="Site LAN", type=app-server, submodel=./controller/model.md

## Dataflows
- **RouterToCell**: from=SiteRouter, to=ControlCell, protocol=Modbus, authentication=credentials
"""

CONTROLLER = """# Controller
## Boundaries
- **Cell**: isTrusted=True

## Servers
- **CellSwitch**: boundary=Cell, type=switch, entry_point=True
- **PLC**: boundary=Cell, type=plc

## Dataflows
- **SwitchToPLC**: from=CellSwitch, to=PLC, protocol=Modbus
"""


_PYTM_ARGS = argparse.Namespace(debug=False, sqldump=None, dfd=None, report=None, exclude=None,
                                seq=None, list=None, colormap=None, describe=None,
                                list_elements=None, json=None, levels=None, stale_days=None)


@pytest.fixture(autouse=True)
def _pytm_cli_args():
    # tm.process() reads pytm's own command line: keep pytest's arguments away from it.
    with patch("pytm.pytm.get_args", return_value=_PYTM_ARGS):
        yield


def _model(md, name):
    return create_threat_model(md, name, name, cve_service=None, validate=False)


def _targets(tm):
    return {getattr(target, "name", "") for _threat, target in tm.threats_raw}


def _descriptions(tm):
    return [str(getattr(t, "description", "")) for t, _ in tm.threats_raw]


def test_entry_components_prefer_declared_entry_points():
    assert entry_components(_model(CONTROLLER, "controller")) == ["CellSwitch"]
    # No entry_point: servers that no other server sends to.
    assert entry_components(_model(SITE, "site")) == ["SiteRouter"]


def test_actors_reaching_finds_direct_and_relayed_actors():
    main = _model(MAIN, "main")
    direct = actors_reaching(main, "SiteGateway")
    assert [r["actor"]["name"] for r in direct] == ["Field Engineer"]
    assert direct[0]["path"] == ["Field Engineer", "SiteGateway"]
    relayed = actors_reaching(main, "Historian")
    assert relayed[0]["path"] == ["Field Engineer", "SiteGateway", "Historian"]
    assert relayed[0]["last_flow"].name == "SiteToHistorian"


def test_direct_actor_makes_entry_component_exposed():
    main = _model(MAIN, "main")
    site = _model(SITE, "site")
    added = inherit_parent_actors(site, main, "SiteGateway", parent_label="main")
    assert added == ["Field Engineer"]

    actor = next(a for a in site.actors if a["name"] == "Field Engineer")
    assert actor["inherited_from"] == "main"
    assert actor["isTrusted"] is False
    assert not actor["inherited_relayed"]
    # The actor keeps an untrusted boundary, copied under a distinct name.
    assert "internet (from main)" in site.boundaries
    assert site.boundaries["internet (from main)"]["isTrusted"] is False

    flow = next(df for df in site.dataflows if getattr(df, "inherited_from", None))
    assert flow.sink.name == "SiteRouter"
    assert flow.protocol == "SSH"
    assert flow.authentication == "credentials"
    assert not getattr(flow, "relayed", False)
    assert [d.name for d in flow.data] == ["Maintenance Session"]

    site.process_threats()
    descriptions = _descriptions(site)
    # The router is reached from the Internet: external exploitation, not the internal variant.
    assert any("exposed server SiteRouter" in d for d in descriptions)
    # Threats on the inherited actor and flow stay in the parent model's report.
    assert "Field Engineer" not in _targets(site)
    assert flow.name not in _targets(site)


def test_without_inheritance_entry_component_is_internal():
    site = _model(SITE, "site")
    site.process_threats()
    assert not any("exposed server SiteRouter" in d for d in _descriptions(site))


def test_relayed_actor_reaches_third_level_without_exposure():
    main = _model(MAIN, "main")
    site = _model(SITE, "site")
    inherit_parent_actors(site, main, "SiteGateway", parent_label="main")
    controller = _model(CONTROLLER, "controller")
    added = inherit_parent_actors(controller, site, "ControlCell", parent_label="site")
    assert added == ["Field Engineer"]

    actor = next(a for a in controller.actors if a["name"] == "Field Engineer")
    assert actor["inherited_from"] == "main"  # origin kept across levels
    assert actor["inherited_via"] == ["SiteGateway", "SiteRouter", "ControlCell"]
    assert actor["inherited_relayed"] is True
    # Boundary copy is not renamed twice.
    assert "internet (from main)" in controller.boundaries

    flow = next(df for df in controller.dataflows if getattr(df, "inherited_from", None))
    assert flow.sink.name == "CellSwitch"
    assert flow.relayed is True
    assert flow.protocol == "Modbus"  # what the cell actually receives
    assert not hasattr(flow, "authentication")  # the relay's credentials, not the actor's

    controller.process_threats()
    assert not any("exposed server CellSwitch" in d for d in _descriptions(controller))
    assert "Field Engineer" not in _targets(controller)


def test_local_actor_with_same_name_is_not_overwritten():
    main = _model(MAIN, "main")
    site_md = SITE.replace("## Servers", "## Actors\n- **Field Engineer**: isTrusted=True\n\n## Servers")
    site = _model(site_md, "site")
    assert inherit_parent_actors(site, main, "SiteGateway") == []
    assert [a["name"] for a in site.actors] == ["Field Engineer"]
    assert not any(getattr(df, "inherited_from", None) for df in site.dataflows)


def test_gdaf_ignores_inherited_flows_and_bridges_to_entry_points():
    main = _model(MAIN, "main")
    site = _model(SITE, "site")
    inherit_parent_actors(site, main, "SiteGateway", parent_label="main")
    controller = _model(CONTROLLER, "controller")
    inherit_parent_actors(controller, site, "ControlCell", parent_label="site")
    # What report_project sets when it pre-creates the sub-models.
    next(s for s in main.servers if s["name"] == "SiteGateway")["_submodel_tm"] = site
    next(s for s in site.servers if s["name"] == "ControlCell")["_submodel_tm"] = controller

    engine = GDAFEngine(main, None, extra_models=[site, controller])
    graph = engine._build_graph()
    # The submodel= boxes are not hops: the engineer lands on the site's entry
    # component, with no shortcut to the controller's CellSwitch.
    engineer_targets = {e["target"] for e in graph["Field Engineer"]["edges"]}
    assert engineer_targets == {"SiteRouter"}
    router_targets = {e["target"] for e in graph["SiteRouter"]["edges"]}
    assert "CellSwitch" in router_targets and "PLC" not in router_targets
    assert graph["SiteGateway"]["edges"] == [] and graph["ControlCell"]["edges"] == []


@pytest.fixture
def three_level_project(tmp_path):
    project = tmp_path / "plant"
    (project / "site" / "controller").mkdir(parents=True)
    (project / "main.md").write_text(MAIN, encoding="utf-8")
    (project / "site" / "model.md").write_text(SITE, encoding="utf-8")
    (project / "site" / "controller" / "model.md").write_text(CONTROLLER, encoding="utf-8")
    return project


def test_project_generation_passes_actors_down_three_levels(three_level_project, tmp_path):
    cve_file = tmp_path / "cve_definitions.yml"
    cve_file.touch()
    generator = ReportGenerator(SeverityCalculator(), MitreMapping(),
                                cve_service=CVEService(tmp_path, cve_file))
    main = generator.generate_project_reports(three_level_project, tmp_path / "out")
    by_entry = {
        tuple(sorted(s.get("name") for s in sub.servers)): sub for sub in main.sub_models
    }
    site = by_entry[("ControlCell", "SiteRouter")]
    controller = by_entry[("CellSwitch", "PLC")]
    for sub in (site, controller):
        assert [a["name"] for a in sub.actors] == ["Field Engineer"]
    assert any("exposed server SiteRouter" in d for d in _descriptions(site))
    # The site diagram draws the inherited actor, not a ghost twin of it.
    site_html = (tmp_path / "out" / "site" / "model_diagram.html").read_text(encoding="utf-8")
    assert site_html.count("Field Engineer") >= 1
