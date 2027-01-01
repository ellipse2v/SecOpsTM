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

"""Parser, validation, and SL-A mapping tests for optional OT zone attributes."""

from pathlib import Path
from unittest.mock import MagicMock

import pytest
import yaml

from threat_analysis.core.cve_service import CVEService
from threat_analysis.core.dsl_lines import canonical_section, suspicious_keys
from threat_analysis.core.model_parser import ModelParser
from threat_analysis.core.model_validator import ModelValidator
from threat_analysis.core.models_module import ThreatModel
from threat_analysis.core.ot_model import (
    OtModelError,
    boundary_is_zone,
    declared_value,
    is_declared,
    normalize_purdue_level,
    normalize_security_level,
)
from threat_analysis.core.sl_a_mapping import (
    SlaMappingError,
    estimate_sl_a,
    load_sl_a_mapping,
    validate_sl_a_mapping,
)
from threat_analysis.validate import ThreatModelValidator, _parse_model_md, validate_model_dir

TEMPLATE_MODEL = """
# System Model: Plain IT

## Boundaries
- **Internal**: isTrusted=True, description="Office network"

## Actors
- **User**: boundary=Internal, description="Employee"

## Servers
- **WebApp**: boundary=Internal, type=web-server, description="App"

## Dataflows
- **User to App**: from=User, to=WebApp, protocol=HTTPS
"""

OT_MODEL = """
# System Model: Hydro Unit

## Boundaries
- **Enterprise**: isTrusted=True, purdue_level=4, sl_t=1, description="Corporate IT"
- **ICS DMZ**: isTrusted=False, purdue_level="3.5", sl_t=2, sl_a=1, zone_owner="OT ops", description="DMZ"
- **Unit Control**: isTrusted=True, purdue_level=1, sl_t=[3,3,3,2,2,2,3], sl_a=2, description="PLCs"

## Conduits
- **Vendor-Remote-Access**: sl_t=2, remote_access=True, description="OEM VPN into the DMZ"

## Actors
- **Turbine OEM**: boundary="ICS DMZ", description="Vendor"

## Servers
- **Jump-Host**: boundary="ICS DMZ", type=workstation, mfa_enabled=True, description="Jump host"
- **PLC**: boundary="Unit Control", type=plc, description="Governor PLC"
- **Historian**: boundary="Enterprise", type=database, description="Corporate historian replica"

## Dataflows
- **OEM-VPN-to-Jump**: from="Turbine OEM", to="Jump-Host", protocol="RDP", conduit="Vendor-Remote-Access"
- **Jump-to-PLC**: from="Jump-Host", to="PLC", protocol="Modbus", conduit="Undeclared-Shop-Floor"
"""


@pytest.fixture
def cve_service():
    return MagicMock(spec=CVEService)


def _parse(markdown: str, cve_service) -> ThreatModel:
    tm = ThreatModel("OT test", "ot", cve_service=cve_service)
    ModelParser(tm, tm.mitre_mapper).parse_markdown(markdown)
    return tm


@pytest.mark.parametrize(
    "raw, expected",
    [
        (3.5, 3.5),
        ("3.5", 3.5),
        (" 3.5 ", 3.5),
        (3, 3),
        ("3", 3),
        (3.0, 3),
        ("3.0", 3),
        (0, 0),
        ("5", 5),
        (None, None),
    ],
)
def test_purdue_level_normalizes_numeric_and_string_forms(raw, expected):
    assert normalize_purdue_level(raw) == expected
    assert type(normalize_purdue_level(raw)) is type(expected) or expected is None


@pytest.mark.parametrize("raw", [3.1, "3.1", 6, -1, "dmz", True, "L3"])
def test_purdue_level_rejects_values_outside_the_allowed_set(raw):
    with pytest.raises(OtModelError):
        normalize_purdue_level(raw)


def test_security_level_scalar_and_vectors_normalize_to_seven_tuple():
    assert normalize_security_level(2) == (2, 2, 2, 2, 2, 2, 2)
    assert normalize_security_level("2") == (2, 2, 2, 2, 2, 2, 2)
    assert normalize_security_level([3, 3, 3, 2, 2, 2, 3]) == (3, 3, 3, 2, 2, 2, 3)
    assert normalize_security_level(["3", "3", "3", "2", "2", "2", "3"]) == (3, 3, 3, 2, 2, 2, 3)
    assert normalize_security_level("3,3,3,2,2,2,3") == (3, 3, 3, 2, 2, 2, 3)
    assert normalize_security_level(None) is None


@pytest.mark.parametrize(
    "raw",
    [5, -1, 2.5, [1, 2, 3], [1, 2, 3, 4, 5, 6, 7, 0], "1,2,3", [0, 0, 0, 0, 0, 0, 9], True],
)
def test_security_level_rejects_out_of_range_and_wrong_length(raw):
    with pytest.raises(OtModelError):
        normalize_security_level(raw, "sl_t")


def test_existing_model_without_ot_attributes_is_unchanged(cve_service):
    tm = _parse(TEMPLATE_MODEL, cve_service)
    validator = ModelValidator(tm)
    errors = validator.validate()
    assert errors == []
    assert validator.warnings == []
    assert tm.ot_errors == []
    assert tm.conduits == {}

    boundary = tm.boundaries["internal"]["boundary"]
    assert boundary.purdue_level is None
    assert boundary.sl_t is None
    assert boundary.sl_a is None
    assert boundary.zone_owner is None
    assert boundary.is_zone is False
    assert boundary_is_zone(tm.boundaries["internal"]) is False
    assert getattr(tm.dataflows[0], "conduit", None) is None


def test_parser_reads_zones_conduits_and_normalizes_levels(cve_service):
    tm = _parse(OT_MODEL, cve_service)
    validator = ModelValidator(tm)
    assert validator.validate() == []
    assert validator.warnings == []

    enterprise = tm.boundaries["enterprise"]["boundary"]
    assert enterprise.purdue_level == 4
    assert enterprise.sl_t == (1, 1, 1, 1, 1, 1, 1)
    assert enterprise.is_zone is True

    dmz = tm.boundaries["ics dmz"]["boundary"]
    assert dmz.purdue_level == 3.5
    assert dmz.sl_a == (1, 1, 1, 1, 1, 1, 1)
    assert dmz.zone_owner == "OT ops"
    assert dmz.is_zone is True

    unit = tm.boundaries["unit control"]["boundary"]
    assert unit.sl_t == (3, 3, 3, 2, 2, 2, 3)
    assert unit.sl_a == (2, 2, 2, 2, 2, 2, 2)

    conduit = tm.conduits["vendor-remote-access"]
    assert conduit["sl_t"] == (2, 2, 2, 2, 2, 2, 2)
    assert conduit["remote_access"] is True
    assert tm.conduit_is_declared("Vendor-Remote-Access") is True

    flows = {flow.name: flow for flow in tm.dataflows}
    assert flows["OEM-VPN-to-Jump"].conduit == "Vendor-Remote-Access"
    # Undeclared conduit names are accepted; PR 2 can report them later.
    assert flows["Jump-to-PLC"].conduit == "Undeclared-Shop-Floor"
    assert tm.conduit_is_declared("Undeclared-Shop-Floor") is False


def test_quoted_vector_alias_and_unquoted_purdue_float(cve_service):
    markdown = """
## Boundaries
- **DMZ**: purdue_level=3.5, sl_t="3,3,3,2,2,2,3", description="ICS DMZ"

## Servers
- **Historian**: boundary=DMZ, type=database, description="Historian"
"""
    tm = _parse(markdown, cve_service)
    assert ModelValidator(tm).validate() == []
    dmz = tm.boundaries["dmz"]["boundary"]
    assert dmz.purdue_level == 3.5
    assert dmz.sl_t == (3, 3, 3, 2, 2, 2, 3)


@pytest.mark.parametrize(
    "attr_text, field, written",
    [
        ("sl_t=3,3,3,2,2,2,3", "sl_t", "3,3,3,2,2,2,3"),
        ("sl_a=3,3,3,2,2,2,3", "sl_a", "3,3,3,2,2,2,3"),
        ("sl_t=3,2", "sl_t", "3,2"),
    ],
)
def test_unquoted_sl_vector_is_a_parser_error(cve_service, attr_text, field, written):
    markdown = f"""
## Boundaries
- **Unit Control**: purdue_level=1, {attr_text}, description="PLCs"

## Servers
- **PLC**: boundary="Unit Control", description="PLC"
"""
    tm = _parse(markdown, cve_service)
    errors = ModelValidator(tm).validate()
    joined = " ".join(errors + tm.ot_errors)
    assert "Unit Control" in joined
    assert f"unquoted {field}={written} is not valid" in joined
    assert f'{field}=[{written}]' in joined
    assert f'{field}="{written}"' in joined
    # The truncated scalar must not become a 7-tuple of the first number.
    assert tm.boundaries["unit control"]["boundary"].sl_t != (3, 3, 3, 3, 3, 3, 3)
    assert tm.boundaries["unit control"].get("sl_t") != (3, 3, 3, 3, 3, 3, 3)


def test_unquoted_sl_vector_on_conduit_is_a_parser_error(cve_service):
    markdown = """
## Boundaries
- **DMZ**: purdue_level=3.5, sl_t=2, description="DMZ"

## Conduits
- **Plant-Link**: sl_t=3,3,3,2,2,2,3, description="Level 3 to DMZ"

## Servers
- **Historian**: boundary=DMZ, description="Historian"
"""
    tm = _parse(markdown, cve_service)
    errors = ModelValidator(tm).validate()
    joined = " ".join(errors + tm.ot_errors)
    assert "Plant-Link" in joined
    assert "unquoted sl_t=3,3,3,2,2,2,3 is not valid" in joined
    assert tm.conduits["plant-link"].get("sl_t") != (3, 3, 3, 3, 3, 3, 3)


def test_valid_sl_forms_and_following_keys_still_parse(cve_service):
    markdown = """
## Boundaries
- **Scalar**: sl_t=3, purdue_level=1, description="Scalar target"
- **Listed**: sl_t=[3,3,3,2,2,2,3], description="List target"
- **Quoted**: sl_t="3,3,3,2,2,2,3", description="Quoted target"

## Servers
- **A**: boundary=Scalar, description="A"
- **B**: boundary=Listed, description="B"
- **C**: boundary=Quoted, description="C"
"""
    tm = _parse(markdown, cve_service)
    assert ModelValidator(tm).validate() == []
    assert tm.ot_errors == []
    assert tm.boundaries["scalar"]["boundary"].sl_t == (3, 3, 3, 3, 3, 3, 3)
    assert tm.boundaries["scalar"]["boundary"].purdue_level == 1
    assert tm.boundaries["listed"]["boundary"].sl_t == (3, 3, 3, 2, 2, 2, 3)
    assert tm.boundaries["quoted"]["boundary"].sl_t == (3, 3, 3, 2, 2, 2, 3)


def test_cli_validator_rejects_unquoted_sl_vector(tmp_path: Path, capsys):
    model_dir = tmp_path / "bad-sl"
    model_dir.mkdir()
    (model_dir / "BOM").mkdir()
    (model_dir / "model.md").write_text(
        """
# System Model: Bad SL

## Boundaries
- **Zone**: isTrusted=True, type=network-on-prem, sl_t=3,3,3,2,2,2,3, description="Bad"

## Actors
- **User**: boundary=Zone, authenticity=credentials, description="User"

## Servers
- **App**: boundary=Zone, type=web-server, machine=virtual, classification=INTERNAL, description="App"

## Conduits
- **Plant-Link**: sl_a=1,2, description="Partial achieved level"
""",
        encoding="utf-8",
    )
    (model_dir / "BOM" / "app.yaml").write_text(
        yaml.dump({"asset": "App", "os_version": "Linux"}),
        encoding="utf-8",
    )
    failures, warnings = validate_model_dir(str(model_dir))
    output = capsys.readouterr().out
    assert failures >= 1
    assert "unquoted sl_t=3,3,3,2,2,2,3 is not valid" in output
    assert "Zone" in output
    assert "line " in output
    assert 'sl_t=[3,3,3,2,2,2,3]' in output
    assert 'sl_t="3,3,3,2,2,2,3"' in output
    assert "unquoted sl_a=1,2 is not valid" in output
    assert "Plant-Link" in output


def test_invalid_purdue_and_sl_are_validation_errors(cve_service):
    markdown = """
## Boundaries
- **Bad Level**: purdue_level=3.2, sl_t=9, description="Invalid"
- **Short Vector**: sl_t=[1,2,3], description="Too short"

## Servers
- **A**: boundary="Bad Level", description="A"
- **B**: boundary="Short Vector", description="B"
"""
    tm = _parse(markdown, cve_service)
    errors = ModelValidator(tm).validate()
    joined = " ".join(errors)
    assert "purdue_level" in joined
    assert "sl_t" in joined
    assert any("exactly 7" in error for error in errors)


def test_sl_a_without_sl_t_is_a_warning_not_an_error(cve_service):
    markdown = """
## Boundaries
- **DMZ**: purdue_level=3.5, sl_a=1, description="Achieved level without a target"

## Servers
- **Jump**: boundary=DMZ, description="Jump host"
"""
    tm = _parse(markdown, cve_service)
    validator = ModelValidator(tm)
    assert validator.validate() == []
    assert any("sl_a is set without sl_t" in warning for warning in validator.warnings)


def test_conduits_section_must_be_registered_or_it_would_be_skipped(cve_service):
    markdown = """
## Boundaries
- **DMZ**: purdue_level=3.5, sl_t=2, description="DMZ"

## Conduits
- **Plant-Link**: sl_t=2, description="Level 3 to DMZ"

## Servers
- **Historian**: boundary=DMZ, description="Historian"
"""
    tm = _parse(markdown, cve_service)
    assert "plant-link" in tm.conduits
    assert tm.conduits["plant-link"]["description"] == "Level 3 to DMZ"


def test_explicit_declaration_tracking_ignores_defaults(cve_service):
    markdown = """
## Boundaries
- **Zone**: sl_t=2, description="Zone"

## Servers
- **Declared MFA**: boundary=Zone, mfa_enabled=True, description="MFA written"
- **Default MFA**: boundary=Zone, description="MFA omitted"

## Actors
- **User**: boundary=Zone, description="User"

## Dataflows
- **Declared Encrypted**: from=User, to="Declared MFA", protocol=HTTPS, is_encrypted=True
- **Protocol Default**: from=User, to="Default MFA", protocol=HTTPS
"""
    tm = _parse(markdown, cve_service)
    declared = next(s for s in tm.servers if s["name"] == "Declared MFA")
    defaulted = next(s for s in tm.servers if s["name"] == "Default MFA")
    assert is_declared(declared, "mfa_enabled") is True
    assert declared_value(declared, "mfa_enabled") is True
    assert is_declared(defaulted, "mfa_enabled") is False
    assert declared_value(defaulted, "mfa_enabled") is None

    flows = {flow.name: flow for flow in tm.dataflows}
    assert is_declared(flows["Declared Encrypted"], "is_encrypted") is True
    assert is_declared(flows["Protocol Default"], "is_encrypted") is False


def test_bundled_sl_a_mapping_loads_and_names_control_sources():
    mapping = load_sl_a_mapping()
    assert mapping["foundational_requirements"] == ["IAC", "UC", "SI", "DC", "RDF", "TRE", "RA"]
    assert mapping["controls"]["mfa_enabled"]["source"] == "model"
    assert mapping["controls"]["patch_level"]["source"] == "bom"
    assert mapping["controls"]["detection_level"]["source"] == "bom"
    assert mapping["controls"]["is_encrypted"]["source"] == "model"


def test_sl_a_mapping_rejects_missing_source_and_unknown_fr():
    base = load_sl_a_mapping()
    broken = {
        "foundational_requirements": list(base["foundational_requirements"]),
        "controls": {
            "mfa_enabled": {
                "source": "spreadsheet",
                "element": "server",
                "attribute": "mfa_enabled",
                "match": {True: {"IAC": 2}},
            }
        },
    }
    with pytest.raises(SlaMappingError, match="source"):
        validate_sl_a_mapping(broken)

    broken["controls"]["mfa_enabled"]["source"] = "model"
    broken["controls"]["mfa_enabled"]["match"] = {True: {"XX": 2}}
    with pytest.raises(SlaMappingError, match="foundational requirement"):
        validate_sl_a_mapping(broken)


def test_sl_a_estimate_counts_only_declared_controls_and_reads_bom(cve_service):
    markdown = """
## Boundaries
- **Zone**: sl_t=2, description="Zone"

## Servers
- **Declared MFA**: boundary=Zone, mfa_enabled=True, description="MFA written"
- **Default MFA**: boundary=Zone, description="MFA omitted"
"""
    tm = _parse(markdown, cve_service)
    declared_only = [s for s in tm.servers if s["name"] == "Declared MFA"]
    default_only = [s for s in tm.servers if s["name"] == "Default MFA"]

    declared_estimate = estimate_sl_a(declared_only)
    default_estimate = estimate_sl_a(default_only)
    assert declared_estimate[0] == 2  # IAC from explicit mfa_enabled=True
    assert declared_estimate[1] == 2  # UC
    assert default_estimate == (0, 0, 0, 0, 0, 0, 0)
    # Unset mfa_enabled defaults to False: MFA is never assumed.
    assert is_declared(default_only[0], "mfa_enabled") is False
    assert declared_value(default_only[0], "mfa_enabled") is None

    bom_estimate = estimate_sl_a(
        default_only,
        bom_by_server={"Default MFA": {"patch_level": "current", "detection_level": "high"}},
    )
    assert bom_estimate[2] >= 2  # SI from patch_level / detection_level
    assert bom_estimate[5] == 3  # TRE from detection_level=high


def test_cli_validator_accepts_ot_model_and_warns_on_sl_a_without_sl_t(tmp_path: Path):
    model_dir = tmp_path / "ot"
    model_dir.mkdir()
    (model_dir / "BOM").mkdir()
    (model_dir / "model.md").write_text(
        """
# System Model: OT CLI

## Boundaries
- **DMZ**: isTrusted=False, type=network-on-prem, purdue_level=3.5, sl_a=1, description="DMZ"

## Actors
- **Vendor**: boundary=DMZ, authenticity=credentials, description="OEM"

## Servers
- **Jump**: boundary=DMZ, type=workstation, machine=virtual, classification=INTERNAL, description="Jump"

## Dataflows
- **Vendor Jump**: from=Vendor, to=Jump, protocol=RDP, conduit="Vendor-Remote-Access"
""",
        encoding="utf-8",
    )
    (model_dir / "BOM" / "jump.yaml").write_text(
        yaml.dump({"asset": "Jump", "os_version": "Linux"}),
        encoding="utf-8",
    )
    failures, warnings = validate_model_dir(str(model_dir))
    assert failures == 0
    assert warnings >= 1

    validator = ThreatModelValidator(str(model_dir))
    validator._load_model()
    assert "Vendor-Remote-Access" not in validator._model.conduits
    assert validator._model.dataflows["Vendor Jump"]["conduit"] == "Vendor-Remote-Access"


def test_cli_validator_rejects_invalid_purdue_level(tmp_path: Path):
    model_dir = tmp_path / "bad"
    model_dir.mkdir()
    (model_dir / "BOM").mkdir()
    (model_dir / "model.md").write_text(
        """
# System Model: Bad Purdue

## Boundaries
- **Zone**: isTrusted=True, type=network-on-prem, purdue_level=9, description="Bad"

## Actors
- **User**: boundary=Zone, authenticity=credentials, description="User"

## Servers
- **App**: boundary=Zone, type=web-server, machine=virtual, classification=INTERNAL, description="App"
""",
        encoding="utf-8",
    )
    (model_dir / "BOM" / "app.yaml").write_text(
        yaml.dump({"asset": "App", "os_version": "Linux"}),
        encoding="utf-8",
    )
    failures, _ = validate_model_dir(str(model_dir))
    assert failures >= 1


def test_explicit_mfa_false_does_not_raise_sl_a(cve_service):
    markdown = """
## Boundaries
- **Zone**: sl_t=2, description="Zone"

## Servers
- **No MFA**: boundary=Zone, mfa_enabled=False, description="MFA explicitly absent"
"""
    tm = _parse(markdown, cve_service)
    server = tm.servers[0]
    assert is_declared(server, "mfa_enabled") is True
    assert declared_value(server, "mfa_enabled") is False
    assert estimate_sl_a([server]) == (0, 0, 0, 0, 0, 0, 0)


def test_ot_zone_keeps_segmentation_and_new_dsl_attributes(cve_service):
    markdown = """
## Boundaries
- **ICS DMZ**: isTrusted=False, segmentation=none, purdue_level=3.5, sl_t=2, description="DMZ"

## Actors
- **Vendor**: boundary="ICS DMZ", privilege=admin, affiliation=supplier, description="OEM"

## Servers
- **Jump**: boundary="ICS DMZ", type=workstation, backup=none, edr=False, firmware_signed=False, description="Jump host"

## Dataflows
- **Vendor Jump**: from=Vendor, to=Jump, protocol=RDP, isEncrypted=True,
  integrity_protected=False, conduit="Vendor-Remote-Access"
"""
    tm = _parse(markdown, cve_service)
    validator = ModelValidator(tm)
    assert validator.validate() == []
    zone = tm.boundaries["ics dmz"]
    assert zone["segmentation"] == "none"
    assert zone["boundary"].is_zone is True
    assert zone["purdue_level"] == 3.5
    jump = next(s for s in tm.servers if s["name"] == "Jump")
    assert jump["backup"] == "none"
    assert jump["edr"] is False
    flow = tm.dataflows[0]
    assert flow.is_encrypted is True
    assert is_declared(flow, "is_encrypted", "isEncrypted") is True
    assert flow.conduit == "Vendor-Remote-Access"
    assert tm.conduit_is_declared("Vendor-Remote-Access") is False


CONDUITS_WITH_FILLER = """
# System Model: Conduit reader

## Boundaries
- **DMZ**: isTrusted=False, type=network-on-prem, purdue_level=3.5, sl_t=2, description="DMZ"

## Actors
- **Vendor**: boundary=DMZ, authenticity=credentials, description="OEM"

## Servers
- **Jump**: boundary=DMZ, type=workstation, machine=virtual, classification=INTERNAL, description="Jump"

## Conduits
Named paths that cross the DMZ:
// vendor access
- **Vendor-Remote-Access**: sl_t=2, remote_access=True, conduit="Vendor-Remote-Access", description="OEM VPN"
- **Plant-Link**: sl_t=2, purdue_level=3.5, zone_owner="OT ops", description="Level 3 to DMZ"

## Dataflows
- **Vendor Jump**: from=Vendor, to=Jump, protocol=RDP, conduit="Vendor-Remote-Access"
"""


def test_conduits_section_is_a_canonical_dsl_section():
    assert canonical_section("## Conduits") == "## Conduits"
    assert canonical_section("## conduits") == "## Conduits"


def test_ot_keys_do_not_look_like_misspelt_structural_keys():
    keys = [
        "sl_t", "sl_a", "purdue_level", "zone_owner", "conduit",
        "remote_access", "from", "to",
    ]
    assert suspicious_keys(keys) == []


@pytest.mark.parametrize("filler", ["Named paths that cross the DMZ:", "// vendor access"])
def test_parser_and_validate_read_conduits_across_prose_and_comments(cve_service, filler):
    markdown = CONDUITS_WITH_FILLER.replace("Named paths that cross the DMZ:\n// vendor access", filler)
    tm = _parse(markdown, cve_service)
    assert set(tm.conduits) == {"vendor-remote-access", "plant-link"}
    assert tm.conduits["vendor-remote-access"]["sl_t"] == (2, 2, 2, 2, 2, 2, 2)
    parsed = _parse_model_md(markdown)
    assert set(parsed.conduits) == {"Vendor-Remote-Access", "Plant-Link"}
    assert parsed.diagnostics.unknown_headers == []
    assert parsed.suspicious_keys == []


def test_validate_reads_conduits_and_does_not_flag_the_header(tmp_path: Path, capsys):
    model_dir = tmp_path / "conduits"
    model_dir.mkdir()
    (model_dir / "BOM").mkdir()
    (model_dir / "model.md").write_text(CONDUITS_WITH_FILLER, encoding="utf-8")
    (model_dir / "BOM" / "jump.yaml").write_text(
        yaml.dump({"asset": "Jump", "os_version": "Linux"}),
        encoding="utf-8",
    )
    failures, _ = validate_model_dir(str(model_dir), verbose=True)
    output = capsys.readouterr().out
    assert failures == 0
    assert "did you mean" not in output
    assert "## Conduits" not in output or "not a DSL section" not in output
    parsed = _parse_model_md(CONDUITS_WITH_FILLER)
    assert "Vendor-Remote-Access" in parsed.conduits
    assert "Plant-Link" in parsed.conduits


def test_cli_existing_minimal_model_has_no_ot_warnings(tmp_path: Path):
    model_dir = tmp_path / "plain"
    model_dir.mkdir()
    (model_dir / "BOM").mkdir()
    (model_dir / "model.md").write_text(
        """
# System Model: Plain

## Boundaries
- **Internal**: isTrusted=True, type=network-on-prem, description="Internal"

## Actors
- **User**: boundary=Internal, authenticity=credentials, description="User"

## Servers
- **WebApp**: boundary=Internal, type=web-server, machine=virtual, classification=INTERNAL, description="App"
""",
        encoding="utf-8",
    )
    (model_dir / "BOM" / "webapp.yaml").write_text(
        yaml.dump({"asset": "WebApp", "os_version": "Linux"}),
        encoding="utf-8",
    )
    failures, warnings = validate_model_dir(str(model_dir))
    assert failures == 0
    assert warnings == 0
