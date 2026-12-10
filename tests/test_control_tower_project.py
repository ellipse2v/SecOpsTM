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


"""The control tower project: three levels, a conventional tower and the SESAR remote tower
reproduced from its security risk assessment. Pins what the rule engine finds on the SESAR
assets, so the comparison in the project README stays true."""

import argparse
import json
from pathlib import Path
from unittest.mock import patch

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
PROJECT = REPO_ROOT / "threatModel_Template" / "projects" / "control_tower"

_PYTM_ARGS = argparse.Namespace(debug=False, sqldump=None, dfd=None, report=None, exclude=None,
                                seq=None, list=None, colormap=None, describe=None,
                                list_elements=None, json=None, levels=None, stale_days=None)


@pytest.fixture(scope="module")
def tower_outputs(tmp_path_factory):
    """Rule-only reports of the whole project, by sub-model folder."""
    from threat_analysis.core.cve_service import CVEService
    from threat_analysis.core.mitre_mapping_module import MitreMapping
    from threat_analysis.generation.report_generator import ReportGenerator
    from threat_analysis.severity_calculator_module import SeverityCalculator

    tmp = tmp_path_factory.mktemp("tower")
    cve_file = tmp / "cve_definitions.yml"
    cve_file.touch()
    with patch("pytm.pytm.get_args", return_value=_PYTM_ARGS):
        generator = ReportGenerator(SeverityCalculator(), MitreMapping(),
                                    cve_service=CVEService(tmp, cve_file))
        generator.generate_project_reports(PROJECT, tmp / "out")
    reports = {}
    for path in (tmp / "out").rglob("*.json"):
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "threats" in data and "model" in data:
            reports[path.parent.relative_to(tmp / "out").as_posix()] = data["threats"]
    return reports, tmp / "out"


def _texts(threats, target):
    return [t["description"] for t in threats if t["target"] == target]


def test_every_level_is_analysed(tower_outputs):
    reports, _out = tower_outputs
    assert set(reports) == {".", "tower", "tower/equipment_room", "remote_tower",
                            "remote_tower/local_unit"}
    assert all(reports.values())


def test_sesar_cyber_threats_found_on_the_remote_tower(tower_outputs):
    reports, _out = tower_outputs
    local, rtc, main = reports["remote_tower/local_unit"], reports["remote_tower"], reports["."]
    # Network/VPN separation corruption (INFF10)
    assert any("VLAN hopping" in d for d in _texts(local, "Aerodrome-Equipment-Communications-Network"))
    # Abuse of rights (CoF1), forging of rights (CoF2), social engineering (INFF6)
    assert any("Privilege abuse" in d for d in _texts(local, "Local Technician"))
    assert any("stolen account" in d for d in _texts(rtc, "RTC Technician"))
    assert any("Phishing" in d for d in _texts(rtc, "RTC Technician"))
    # Encoding data between the WAN link and the cameras (report section 6.2)
    assert _texts(rtc, "Local-Unit-to-WAN")
    assert _texts(local, "Camera-to-Network")
    # Data from untrustworthy sources (CoI7) and denial of service (INF19)
    assert any("forged ASTERIX" in d for d in _texts(rtc, "WAN-to-CTU"))
    assert any("flood" in d for d in _texts(rtc, "WAN-to-CTU"))
    # Radio spoofing (INFF12) on the VHF frequencies both towers share
    assert any("forged or replayed" in d for d in _texts(main, "VHF-Uplink"))
    assert any("jammed" in d for d in _texts(main, "VHF-Uplink"))
    # Malware on the lighting and the PTZ unit (report section 6.2)
    assert any("Modbus" in d for d in _texts(main, "RTC-Lighting-Control"))
    assert _texts(local, "PTZ-Unit")


def test_actors_cross_from_one_tower_to_the_other(tower_outputs):
    _reports, out = tower_outputs
    local_dot = (out / "remote_tower" / "local_unit" / "model.dot").read_text(encoding="utf-8")
    # The shared VHF radio site carries a pilot down to the remote tower's radio gateway.
    assert "Pilot via Aircraft, VHF-Radio-Site, Remote-Tower-Centre, Local-Unit to Radio-Gateway-APT" in local_dot
    room_dot = (out / "tower" / "equipment_room" / "model.dot").read_text(encoding="utf-8")
    assert "Vendor Support Engineer via Vendor-Support-Portal, Control-Tower, Equipment-Room to Remote-Maintenance-Gateway" in room_dot
