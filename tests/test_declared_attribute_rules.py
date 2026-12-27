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


"""Security attributes the DSL documents now change the rule-based threat list.

patch_level, isHardened, integrity, detection_level, ips, providesAuthentication, isPII,
isPassword, isCryptographicKey, isIntegrityCritical, credentialsLife and storage_location
were documented with a threat effect that no rule implemented.
"""

import pytest

from threat_analysis.core.model_parser import ModelParser
from threat_analysis.core.models_module import ThreatModel
from threat_analysis.custom_threats import get_custom_threats

BASE = """# System Model: Attributes
## Boundaries
- **Internet**: isTrusted=False
- **LAN**: isTrusted=True
## Actors
- **User**: boundary="Internet"{actor}
## Servers
- **Web**: boundary="LAN", type=web-server
- **Host**: boundary="LAN"{host}
## Data
- **Rec**: classification=RESTRICTED{data}
## Dataflows
- **U2W**: from="User", to="Web", protocol=HTTP, data="Rec"
- **W2H**: from="Web", to="Host", protocol=TCP, data="Rec"
"""


def _descriptions(actor="", host="", data=""):
    tm = ThreatModel("Attributes", "attributes")
    ModelParser(tm, tm.mitre_mapper).parse_markdown(BASE.format(actor=actor, host=host, data=data))
    return {t["description"] for t in get_custom_threats(tm)}


def _added(**kw):
    return _descriptions(**kw) - _descriptions()


def _removed(**kw):
    return _descriptions() - _descriptions(**kw)


def _has(descriptions, text):
    return any(text in d for d in descriptions)


def test_outdated_patch_level_replaces_the_generic_fallback():
    assert _has(_added(host=", patch_level=outdated"), "Known vulnerabilities left unpatched on Host")
    assert _has(_removed(host=", patch_level=outdated"), "Unpatched software or weak configuration on Host")


def test_patched_and_hardened_server_drops_the_generic_fallback():
    assert _has(_removed(host=", patch_level=current, isHardened=True"), "Unpatched software or weak configuration")
    # One of the two alone is not enough
    assert not _removed(host=", isHardened=True")
    assert not _removed(host=", patch_level=current")


@pytest.mark.parametrize("host,text", [
    (", type=database, integrity=critical", "whose integrity is critical"),
    (", detection_level=none", "Intrusion on Host goes unnoticed"),
    (", type=firewall, ips=False", "has no intrusion prevention"),
])
def test_server_attribute_adds_its_threat(host, text):
    assert _has(_added(host=host), text)


def test_integrity_critical_only_on_data_stores():
    assert not _has(_added(host=", type=web-server, integrity=critical"), "whose integrity is critical")


def test_detection_level_unset_adds_nothing():
    assert not _has(_descriptions(), "goes unnoticed")


def test_provides_authentication_on_an_actor():
    assert _has(_added(actor=", providesAuthentication=True"), "vouches for the identity")


@pytest.mark.parametrize("flag", ["isPassword=True", "isCryptographicKey=True"])
def test_secret_data_on_a_cleartext_flow_is_a_credentials_threat(flag):
    added = _added(data=", " + flag)
    assert _has(added, "Credentials for Web are sent unencrypted from User")


@pytest.mark.parametrize("flag", ["isPII=True", "isConfidentialityCritical=True"])
def test_personal_or_confidential_data_counts_as_sensitive(flag):
    assert _has(_added(data=", " + flag), "Sensitive data transmitted in cleartext")


def test_personal_data_stored_on_a_server():
    added = _added(data=', isPII=True, storage_location=["Host"]')
    assert _has(added, "Bulk theft of the personal data stored in Host")
    assert not _has(_added(data=", isPII=True"), "Bulk theft")  # stored nowhere declared


@pytest.mark.parametrize("life,text", [
    ("HARDCODED", "are hard-coded"),
    ("LONG", "Long-lived credentials"),
    ("MANUAL", "rotated by hand"),
])
def test_credentials_life(life, text):
    assert _has(_added(data=f", credentialsLife={life}"), text)


def test_integrity_critical_data_on_an_unauthenticated_flow():
    assert _has(_added(data=", isIntegrityCritical=True"), "Integrity-critical data from User to Web")
