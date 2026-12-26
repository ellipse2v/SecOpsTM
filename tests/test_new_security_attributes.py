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


"""Security facts the DSL could not state before: privilege and affiliation of actors,
backups, default or shared credentials, EDR, firmware signing and secure boot on servers,
message integrity on flows, segmentation of a zone. Each adds a threat when declared, and
nothing when unset."""

import pytest

from threat_analysis.core.dsl_constants import DSL_ENUMS
from threat_analysis.core.model_parser import ModelParser
from threat_analysis.core.models_module import ThreatModel
from threat_analysis.custom_threats import get_custom_threats

BASE = """# System Model: New attributes
## Boundaries
- **Internet**: isTrusted=False
- **LAN**: isTrusted=True{zone}
## Actors
- **Staff**: boundary="LAN", authenticity=credentials, isTrusted=True{actor}
## Servers
- **Host**: boundary="LAN"{host}
- **Store**: boundary="LAN", type=database{store}
## Dataflows
- **S2H**: from="Staff", to="Host", protocol=HTTPS
- **H2S**: from="Host", to="Store", protocol=TCP, authentication=none{flow}
"""

KEYS = ("zone", "actor", "host", "store", "flow")


def _descriptions(**kw):
    tm = ThreatModel("New", "new")
    ModelParser(tm, tm.mitre_mapper).parse_markdown(BASE.format(**{k: kw.get(k, "") for k in KEYS}))
    return {t["description"] for t in get_custom_threats(tm)}


def _added(**kw):
    return _descriptions(**kw) - _descriptions()


def _has(descriptions, text):
    return any(text in d for d in descriptions)


@pytest.mark.parametrize("where,attrs,text", [
    ("actor", ", privilege=admin", "administrator rights over everything Staff manages"),
    ("actor", ", affiliation=contractor", "comes in through Staff's legitimate access"),
    ("actor", ", affiliation=supplier", "(a supplier)"),
    ("host", ", backup=none", "no backup to restore from"),
    ("host", ", backup=online", "also deletes or encrypts its online backups"),
    ("host", ", default_credentials=True", "Vendor default credentials on Host"),
    ("host", ", shared_accounts=True", "Shared account on Host"),
    ("host", ", edr=False", "no endpoint detection and response"),
    ("host", ", firmware_signed=False", "without checking a signature"),
    ("host", ", secure_boot=False", "boot chain of Host is not verified"),
    ("zone", ", segmentation=none", "Host sits in a flat zone"),
    ("store", ", internet_facing=True", "Database Store is reachable from the Internet"),
    ("flow", ", integrity_protected=False", "carry no signature or MAC"),
])
def test_declared_value_adds_its_threat(where, attrs, text):
    assert _has(_added(**{where: attrs}), text)


@pytest.mark.parametrize("where,attrs", [
    ("actor", ", privilege=user"), ("actor", ", affiliation=employee"),
    ("host", ", backup=offline"), ("host", ", edr=True"), ("host", ", firmware_signed=True"),
    ("zone", ", segmentation=firewall"), ("flow", ", integrity_protected=True"),
])
def test_safe_value_adds_nothing(where, attrs):
    assert not _added(**{where: attrs})


def test_signed_messages_remove_the_missing_authentication_spoofing():
    plain = _descriptions()
    signed = _descriptions(flow=", integrity_protected=True")
    assert _has(plain, "Spoofing of data from Host to Store")
    assert not _has(signed, "Spoofing of data from Host to Store")


def test_validator_knows_the_new_values():
    assert DSL_ENUMS["Server.backup"] == ["none", "online", "offline"]
    assert "admin" in DSL_ENUMS["Actor.privilege"]
    assert "contractor" in DSL_ENUMS["Actor.affiliation"]
    assert "none" in DSL_ENUMS["Boundary.segmentation"]
    for key in ("Server.default_credentials", "Server.edr", "Server.firmware_signed",
                "Server.secure_boot", "Server.shared_accounts", "Dataflow.integrity_protected"):
        assert DSL_ENUMS[key] == [True, False]
