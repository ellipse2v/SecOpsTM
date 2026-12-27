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


"""The camelCase dataflow flags the docs once listed reach the rules like snake_case ones.

docs/dsl-syntax.md documented isEncrypted, isAuthenticated, ipFiltered and readOnly while
the rule engine, GDAF and the AI prompts read is_encrypted, is_authenticated, ip_filtered
and readonly: a flow written from the docs kept its cleartext and write threats.
"""

import pytest

from threat_analysis.core.gdaf_engine import GDAFEngine
from threat_analysis.core.model_parser import ModelParser
from threat_analysis.core.models_module import ThreatModel
from threat_analysis.custom_threats import get_custom_threats

MODEL = """# System Model: Names
## Boundaries
- **Internet**: isTrusted=False
- **LAN**: isTrusted=True
## Actors
- **User**: boundary="Internet"
## Servers
- **Web**: boundary="LAN", type=web-server
- **DB**: boundary="LAN", type=database
## Data
- **Rec**: classification=RESTRICTED
## Dataflows
- **U2W**: from="User", to="Web", protocol=HTTP, data="Rec"{u2w}
- **W2D**: from="Web", to="DB", protocol=TCP, data="Rec"{w2d}
"""


def _threats(u2w="", w2d=""):
    tm = ThreatModel("Names", "names")
    ModelParser(tm, tm.mitre_mapper).parse_markdown(MODEL.format(u2w=u2w, w2d=w2d))
    return tm, {t["description"] for t in get_custom_threats(tm)}


@pytest.mark.parametrize("camel,snake", [
    ("isEncrypted=True", "is_encrypted=True"),
    ("isAuthenticated=True", "is_authenticated=True"),
])
def test_camel_case_flow_flags_act_like_snake_case(camel, snake):
    assert _threats(u2w=", " + camel)[1] == _threats(u2w=", " + snake)[1]


def test_is_encrypted_camel_case_removes_the_cleartext_threat():
    _, plain = _threats()
    _, encrypted = _threats(u2w=", isEncrypted=True")
    assert any("unencrypted channel from User" in d for d in plain)
    assert not any("unencrypted channel from User" in d for d in encrypted)


@pytest.mark.parametrize("flags", [
    ", authorization=none, readOnly=False",
    ", ipFiltered=False",
])
def test_camel_case_write_and_filter_flags_fire_their_rules(flags):
    _, base = _threats()
    _, flagged = _threats(w2d=flags)
    assert flagged - base


def test_parser_stores_the_snake_case_name():
    tm, _ = _threats(w2d=", isEncrypted=True, readOnly=True, ipFiltered=True")
    flow = next(f for f in tm.dataflows if f.name == "W2D")
    assert flow.is_encrypted is True
    assert flow.readonly is True
    assert flow.ip_filtered is True


def test_mfa_is_not_assumed_when_unset():
    """docs/dsl-syntax.md says mfa_enabled defaults to False: GDAF must not gate brute force."""
    assert GDAFEngine.hop_controls({}, {})["mfa"] is False
    assert GDAFEngine.hop_controls({}, {"mfa_enabled": True})["mfa"] is True
