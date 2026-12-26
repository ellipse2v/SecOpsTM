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


"""Threats that a control declared in the model covers are marked, not dropped."""

import json
from pathlib import Path

from threat_analysis.core.declared_controls import DeclaredControls, load_controls
from threat_analysis.core.model_parser import ModelParser
from threat_analysis.core.models_module import ThreatModel
from threat_analysis.core.report_serializer import ReportSerializer

MODEL = """# System Model: Controls
## Boundaries
- **Internet**: isTrusted=False
- **LAN**: isTrusted=True
## Actors
- **User**: boundary="Internet"
## Servers
- **Shop**: boundary="LAN", type=web-server, waf=True, mfa_enabled=True
- **Blog**: boundary="LAN", type=web-server
- **Edge**: boundary="LAN", type=load-balancer, waf=True
- **App**: boundary="LAN", type=web-server
- **Vault**: boundary="LAN", type=database, encryption=transparent
- **Old DB**: boundary="LAN", type=database, encryption=none
## Dataflows
- **U2S**: from="User", to="Shop", protocol=HTTPS
- **U2B**: from="User", to="Blog", protocol=HTTP
- **U2E**: from="User", to="Edge", protocol=HTTPS
- **E2A**: from="Edge", to="App", protocol=HTTP
"""


def _model():
    tm = ThreatModel("Controls", "controls")
    ModelParser(tm, tm.mitre_mapper).parse_markdown(MODEL)
    return tm


def _threat(target, description="", techniques=()):
    return {"target": target, "description": description,
            "mitre_techniques": [{"id": t} for t in techniques]}


def test_waf_marks_injection_threats_only():
    threats = [
        _threat("Shop", "SQL injection in the search form", ["T1190"]),
        _threat("Shop", "Missing authentication on the admin route", ["T1190"]),
        _threat("Shop", "Denial of service on the shop", ["T1499"]),
        _threat("Blog", "SQL injection in the comment form"),
    ]
    assert DeclaredControls(_model()).mark(threats) == 1
    assert threats[0]["declared_controls"] == ["WAF"]
    assert "declared_controls" not in threats[1]  # T1190, but a WAF does not add authentication
    assert "declared_controls" not in threats[2]
    assert "declared_controls" not in threats[3]  # Blog declares no WAF


def test_waf_on_the_front_node_covers_the_server_behind_it():
    threats = [_threat("App", "Cross-site scripting in the profile page")]
    DeclaredControls(_model()).mark(threats)
    assert threats[0]["declared_controls"] == ["WAF"]


def test_mfa_covers_brute_force_sub_techniques():
    threats = [_threat("Shop", "Password spraying", ["T1110.003"]), _threat("Blog", "x", ["T1110"])]
    DeclaredControls(_model()).mark(threats)
    assert threats[0]["declared_controls"] == ["MFA"]
    assert "declared_controls" not in threats[1]


def test_encryption_at_rest_needs_a_value_other_than_none():
    threats = [_threat("Vault", "Stolen disk from the decommissioned vault server"),
               _threat("Old DB", "Stolen disk from the decommissioned DB server")]
    DeclaredControls(_model()).mark(threats)
    assert threats[0]["declared_controls"] == ["encryption at rest"]
    assert "declared_controls" not in threats[1]


def test_encrypted_flow_covers_sniffing_only_when_every_flow_is_encrypted():
    threats = [_threat("User → Shop", "Network sniffing", ["T1040"]),
               _threat("User → Blog", "Network sniffing", ["T1040"])]
    DeclaredControls(_model()).mark(threats)
    assert threats[0]["declared_controls"] == ["encrypted channel"]
    assert "declared_controls" not in threats[1]  # HTTP


def test_undeclared_control_never_matches():
    """mfa_enabled unset is not MFA, and no attribute means no control."""
    assert DeclaredControls(_model()).present("Blog") == []


def test_json_export_carries_the_labels_and_validates():
    import jsonschema

    tm = _model()
    threats = [dict(_threat("Shop", "SQL injection", ["T1190"]), source="pytm",
                    stride_category="Tampering", severity={"score": 5.0})]
    DeclaredControls(tm).mark(threats)
    report = ReportSerializer.serialize(tm, threats)
    assert report["threats"][0]["declared_controls"] == ["WAF"]
    schema = json.loads((Path(__file__).resolve().parents[1] / "threat_analysis" / "schemas" / "v1"
                         / "threat_model_report.schema.json").read_text(encoding="utf-8"))
    jsonschema.validate(report, schema)


def test_config_lists_only_preventive_controls():
    """Detection (ids, detection_level) stops nothing: it must not mark threats."""
    controls = load_controls()
    assert {"waf", "mfa", "encryption_at_rest", "encrypted_channel"} <= controls.keys()
    assert not any("ids" in c["when"] or "detection_level" in c["when"] for c in controls.values())


def test_encryption_at_rest_does_not_cover_a_dump_through_the_application():
    """A threat listing "SQL injection, backup, stolen disk" stays unmarked: the dump
    through the application reads through transparent encryption."""
    threats = [
        _threat("Vault", "Passwords are stored with a fast hash: any dump (SQL injection, backup, "
                         "stolen disk) gives them away"),
        _threat("Vault", "Theft of a backup tape holding the vault data"),
    ]
    DeclaredControls(_model()).mark(threats)
    assert "declared_controls" not in threats[0]
    assert threats[1]["declared_controls"] == ["encryption at rest"]
