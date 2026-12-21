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


"""Parent dataflows that name the sub-model component they reach (to_component= /
from_component=), and the multi-level air traffic control template built on them."""

import argparse
import json
import logging
from pathlib import Path
from unittest.mock import patch

import pytest

from threat_analysis.core.gdaf_engine import GDAFEngine
from threat_analysis.core.model_factory import create_threat_model
from threat_analysis.core.model_validator import ModelValidator
from threat_analysis.core.submodel_inheritance import (
    actors_reaching,
    inherit_parent_actors,
    inner_component,
    inner_component_rest,
    internal_reach,
)
from threat_analysis.generation.diagram_generator import DiagramGenerator

REPO_ROOT = Path(__file__).resolve().parent.parent

# An airport in miniature: a ground segment and an aircraft, both sub-models.
MAIN = """# Airport
## Boundaries
- **Ground**: isTrusted=True
- **Airspace**: isTrusted=True
- **Cabin Devices**: isTrusted=False

## Actors
- **Passenger**: boundary="Cabin Devices", isTrusted=False
- **Controller**: boundary=Ground, isTrusted=True

## Servers
- **GroundSegment**: boundary=Ground, type=ground-station, submodel=./ground/model.md
- **Aircraft**: boundary=Airspace, type=server, submodel=./aircraft/model.md

## Dataflows
- **PassengerWifi**: from=Passenger, to=Aircraft, to_component="Entertainment", protocol=WiFi, is_encrypted=False, is_authenticated=False
- **ControllerConsole**: from=Controller, to=GroundSegment, to_component="Centre", protocol=TCP, is_authenticated=True
- **Surveillance**: from=Aircraft, from_component="Transponder", to=GroundSegment, to_component="Radar", protocol=RF, is_encrypted=False, is_authenticated=False
- **Broadcast**: from=Aircraft, from_component="Transponder", to=GroundSegment, to_component="AdsbStation", protocol=RF, is_encrypted=False, is_authenticated=False
"""

GROUND = """# Ground
## Boundaries
- **Sites**: isTrusted=True

## Servers
- **Radar**: boundary=Sites, type=radar
- **AdsbStation**: boundary=Sites, type=ground-station
- **Centre**: boundary=Sites, type=server

## Dataflows
- **RadarToCentre**: from=Radar, to=Centre, protocol=TCP
- **AdsbToCentre**: from=AdsbStation, to=Centre, protocol=TCP
"""

# The entertainment system has no route to the transponder.
AIRCRAFT = """# Aircraft
## Boundaries
- **Avionics**: isTrusted=True
- **Cabin**: isTrusted=False

## Servers
- **Transponder**: boundary=Avionics, type=avionics
- **Entertainment**: boundary=Cabin, type=server
- **Cabinet**: boundary=Cabin, type=router, submodel=./cabinet/model.md

## Dataflows
- **EntertainmentToCabinet**: from=Entertainment, to=Cabinet, to_component="Gateway/Port", protocol=Ethernet
"""

_PYTM_ARGS = argparse.Namespace(debug=False, sqldump=None, dfd=None, report=None, exclude=None,
                                seq=None, list=None, colormap=None, describe=None,
                                list_elements=None, json=None, levels=None, stale_days=None)


@pytest.fixture(autouse=True)
def _pytm_cli_args():
    with patch("pytm.pytm.get_args", return_value=_PYTM_ARGS):
        yield


def _model(md, name):
    return create_threat_model(md, name, name, cve_service=None, validate=False)


def _flow(tm, name):
    return next(df for df in tm.dataflows if df.name == name)


def _inherited_sinks(tm, actor):
    return sorted(df.sink.name for df in tm.dataflows
                  if getattr(df, "inherited_from", None) and df.source.name == actor)


def test_inner_component_and_rest_split_a_path():
    tm = _model(AIRCRAFT, "aircraft")
    flow = _flow(tm, "EntertainmentToCabinet")
    assert inner_component(flow, "to") == "Gateway"
    assert inner_component_rest(flow, "to") == "Port"
    assert inner_component(flow, "from") == ""


def test_actor_enters_at_the_named_component_only():
    main, aircraft = _model(MAIN, "main"), _model(AIRCRAFT, "aircraft")
    inherit_parent_actors(aircraft, main, "Aircraft", parent_label="main")
    # Without to_component the passenger was wired to every entry component,
    # the transponder included.
    assert _inherited_sinks(aircraft, "Passenger") == ["Entertainment"]


def test_unknown_component_falls_back_to_entry_components(caplog):
    main = _model(MAIN.replace('to_component="Entertainment"', 'to_component="Nowhere"'), "main")
    aircraft = _model(AIRCRAFT, "aircraft")
    with caplog.at_level(logging.WARNING):
        inherit_parent_actors(aircraft, main, "Aircraft", parent_label="main")
    assert "Nowhere" in caplog.text
    assert _inherited_sinks(aircraft, "Passenger") == ["Entertainment", "Transponder"]


def test_path_goes_down_one_more_level_and_reinheritance_does_not_crash():
    cabinet_md = """# Cabinet
## Boundaries
- **Rack**: isTrusted=True
## Servers
- **Gateway**: boundary=Rack, type=router, submodel=./gateway/model.md
- **Switch**: boundary=Rack, type=switch
## Dataflows
- **GatewayToSwitch**: from=Gateway, to=Switch, protocol=Ethernet
"""
    gateway_md = """# Gateway
## Boundaries
- **Board**: isTrusted=True
## Servers
- **Port**: boundary=Board, type=router
- **Filter**: boundary=Board, type=firewall
## Dataflows
- **PortToFilter**: from=Port, to=Filter, protocol=Ethernet
"""
    main, aircraft = _model(MAIN, "main"), _model(AIRCRAFT, "aircraft")
    inherit_parent_actors(aircraft, main, "Aircraft", parent_label="main")
    cabinet = _model(cabinet_md, "cabinet")
    inherit_parent_actors(cabinet, aircraft, "Cabinet", parent_label="aircraft")
    assert _inherited_sinks(cabinet, "Passenger") == ["Gateway"]
    gateway = _model(gateway_md, "gateway")
    # The passenger's last flow into Gateway is itself an inherited flow (it carries
    # inherited_from): copying its properties used to pass inherited_from twice.
    assert inherit_parent_actors(gateway, cabinet, "Gateway", parent_label="cabinet") == ["Passenger"]
    assert _inherited_sinks(gateway, "Passenger") == ["Port"]


def test_actor_does_not_cross_a_sub_model_where_its_components_do_not_connect():
    main = _model(MAIN, "main")
    aircraft = _model(AIRCRAFT, "aircraft")
    inner = {"aircraft": internal_reach(aircraft)}
    # Passenger data enters the aircraft at the entertainment system; the radar
    # replies leave from the transponder, which it cannot reach.
    assert [r["actor"]["name"] for r in actors_reaching(main, "GroundSegment", inner)] == ["Controller"]
    # Without the sub-model's inside, the box is assumed to forward everything.
    assert {r["actor"]["name"] for r in actors_reaching(main, "GroundSegment")} == {"Controller", "Passenger"}
    connected = _model(AIRCRAFT + "- **CabinToTransponder**: from=Entertainment, to=Transponder, protocol=Ethernet\n",
                       "aircraft")
    inner = {"aircraft": internal_reach(connected)}
    assert {r["actor"]["name"] for r in actors_reaching(main, "GroundSegment", inner)} == {"Controller", "Passenger"}


def test_radio_links_to_two_components_are_two_links():
    main = _model(MAIN, "main")
    main.process_threats()
    jammed = [str(t.description) for t, _ in main.threats_raw if "jammed or saturated" in str(t.description)]
    # One jamming threat per receiving component, not one for the whole box pair.
    assert len(jammed) == 2
    assert any("Radar (GroundSegment)" in d for d in jammed)
    assert any("AdsbStation (GroundSegment)" in d for d in jammed)
    assert all("Transponder (Aircraft)" in d for d in jammed)


def test_sub_model_box_gets_no_server_rule_threats():
    main = _model(MAIN, "main")
    main.process_threats()
    targets = {getattr(target, "name", "") for _t, target in main.threats_raw}
    # Its components get them in the sub-model's own report.
    assert "Aircraft" not in targets and "GroundSegment" not in targets


def test_validator_rejects_component_on_a_plain_server():
    md = MAIN.replace("type=ground-station, submodel=./ground/model.md", "type=ground-station")
    errors = ModelValidator(_model(md, "main")).validate()
    assert any("to_component=" in e and "GroundSegment" in e for e in errors)
    assert not any("_component=" in e for e in ModelValidator(_model(MAIN, "main")).validate())


def test_ghosts_are_wired_to_the_named_components():
    ground = _model(GROUND, "ground")
    connections = [
        {"direction": "incoming", "peer": "Aircraft", "protocol": "RF", "inner": "Radar"},
        {"direction": "incoming", "peer": "Aircraft", "protocol": "RF", "inner": "AdsbStation"},
        {"direction": "incoming", "peer": "Controller", "protocol": "TCP", "inner": ""},
    ]
    ghosts = DiagramGenerator()._build_ghost_connections(ground, connections)
    wired = {(g["node_label"].split("\n")[0], g["internal_node"]) for g in ghosts}
    # Named components for the aircraft; the entry components for the unnamed flow.
    assert wired == {("Aircraft", "Radar"), ("Aircraft", "AdsbStation"),
                     ("Controller", "Radar"), ("Controller", "AdsbStation")}


def test_gdaf_bridges_to_and_from_the_named_components():
    main = _model(MAIN, "main")
    ground, aircraft = _model(GROUND, "ground"), _model(AIRCRAFT, "aircraft")
    next(s for s in main.servers if s["name"] == "GroundSegment")["_submodel_tm"] = ground
    next(s for s in main.servers if s["name"] == "Aircraft")["_submodel_tm"] = aircraft
    graph = GDAFEngine(main, None, extra_models=[ground, aircraft])._build_graph()
    assert "Entertainment" in {e["target"] for e in graph["Passenger"]["edges"]}
    assert "Centre" in {e["target"] for e in graph["Controller"]["edges"]}
    # The radar link leaves the aircraft from the transponder only, and lands on the
    # named ground components (the boxes themselves are no longer hops).
    assert {e["target"] for e in graph["Transponder"]["edges"]} == {"Radar", "AdsbStation"}
    assert not {"Radar", "AdsbStation", "GroundSegment"} & {e["target"] for e in graph["Entertainment"]["edges"]}
    assert graph["GroundSegment"]["edges"] == [] and graph["GroundSegment"]["submodel_box"]


# --- The multi-level air traffic control template -----------------------------------

ATC_PROJECT = REPO_ROOT / "threatModel_Template" / "projects" / "air_traffic_control"
ATC_FLAT = REPO_ROOT / "threatModel_Template" / "Air_Traffic_Control" / "model.md"


@pytest.fixture(scope="module")
def atc_outputs(tmp_path_factory):
    """Rule-only threats of the flat model and of the multi-level project."""
    from threat_analysis.core.cve_service import CVEService
    from threat_analysis.core.mitre_mapping_module import MitreMapping
    from threat_analysis.generation.report_generator import ReportGenerator
    from threat_analysis.severity_calculator_module import SeverityCalculator

    tmp = tmp_path_factory.mktemp("atc")
    cve_file = tmp / "cve_definitions.yml"
    cve_file.touch()
    with patch("pytm.pytm.get_args", return_value=_PYTM_ARGS):
        generator = ReportGenerator(SeverityCalculator(), MitreMapping(),
                                    cve_service=CVEService(tmp, cve_file))
        generator.generate_project_reports(ATC_PROJECT, tmp / "out")
        flat = _model(ATC_FLAT.read_text(encoding="utf-8"), "flat")
        flat.process_threats()
    multi = []
    for path in (tmp / "out").rglob("*.json"):
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "threats" in data and "model" in data:
            multi.append((path.relative_to(tmp / "out").as_posix(), data))
    return flat, multi, tmp / "out"


def test_atc_project_keeps_every_threat_of_the_flat_model(atc_outputs):
    flat, multi, _out = atc_outputs
    flat_keys = {(getattr(target, "name", ""), str(t.stride_category)) for t, target in flat.threats_raw}
    multi_keys = {(t["target"], t["stride_category"]) for _p, d in multi for t in d["threats"]}
    # The core network cabinet is detailed one level down: its modules carry its threats.
    missing = {k for k in flat_keys if k[0] != "Core-Network-Cabinet"} - multi_keys
    assert missing == set()


def test_atc_project_actors_reach_the_right_components(atc_outputs):
    _flat, _multi, out = atc_outputs
    cabinet_dot = (out / "aircraft" / "core_network" / "model.dot").read_text(encoding="utf-8")
    # Three levels down: the technician through the wireless LAN unit, the passenger
    # through the Ethernet gateway module.
    assert "Maintenance Technician via Data-Loader, Aircraft, Core-Network-Cabinet to Terminal-Wireless-LAN-Unit" in cabinet_dot
    assert "to Ethernet-Gateway-Module (inherited from main)" in cabinet_dot
    aircraft_dot = (out / "aircraft" / "model.dot").read_text(encoding="utf-8")
    assert "Passenger via Aircraft to In-Flight-Entertainment" in aircraft_dot
    assert "Passenger via Aircraft to Mode-S-Transponder" not in aircraft_dot
