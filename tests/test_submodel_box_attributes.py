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

"""A submodel= box passes its impact levels and severity multiplier to the
components of its sub-model that declare none of their own."""

import argparse
from unittest.mock import patch

import pytest

from threat_analysis.core.model_factory import create_threat_model
from threat_analysis.core.submodel_inheritance import inherit_box_attributes

_PYTM_ARGS = argparse.Namespace(debug=False, sqldump=None, dfd=None, report=None, exclude=None,
                                seq=None, list=None, colormap=None, describe=None,
                                list_elements=None, json=None, levels=None, stale_days=None)

MAIN = """# Shop
## Boundaries
- **Inside**: isTrusted=True

## Servers
- **Cluster**: boundary=Inside, type=database, submodel=./db/model.md, confidentiality=critical, integrity=high

## Severity Multipliers
- **Cluster**: 3.0
"""

DB = """# Db
## Boundaries
- **Db Zone**: isTrusted=True

## Servers
- **Primary**: boundary="Db Zone", type=database
- **Monitor**: boundary="Db Zone", type=server, confidentiality=low
- **Standby**: boundary="Db Zone", type=database

## Dataflows
- **Replication**: from=Primary, to=Standby, protocol=TCP

## Severity Multipliers
- **Standby**: 1.5
"""


@pytest.fixture(autouse=True)
def _pytm_cli_args():
    with patch("pytm.pytm.get_args", return_value=_PYTM_ARGS):
        yield


def _models():
    main = create_threat_model(MAIN, "main", "main", cve_service=None, validate=False)
    db = create_threat_model(DB, "db", "db", cve_service=None, validate=False)
    box = next(s for s in main.servers if s["name"] == "Cluster")
    return main, db, box


def _server(tm, name):
    return next(s for s in tm.servers if s["name"] == name)


def test_components_without_impact_levels_take_the_box_ones():
    main, db, box = _models()
    changed = inherit_box_attributes(db, box, main.severity_multipliers.get("Cluster"))
    primary = _server(db, "Primary")
    assert primary["confidentiality"] == "critical" and primary["integrity"] == "high"
    assert primary["inherited_impact_from"] == "Cluster"
    assert "Primary" in changed


def test_declared_impact_levels_are_kept():
    main, db, box = _models()
    inherit_box_attributes(db, box, main.severity_multipliers.get("Cluster"))
    monitor = _server(db, "Monitor")
    assert monitor["confidentiality"] == "low" and "integrity" not in monitor


def test_box_multiplier_fills_missing_multipliers_only():
    main, db, box = _models()
    inherit_box_attributes(db, box, main.severity_multipliers.get("Cluster"))
    assert db.severity_multipliers["Primary"] == 3.0
    assert db.severity_multipliers["Standby"] == 1.5


def test_box_without_levels_changes_nothing():
    _main, db, _box = _models()
    assert inherit_box_attributes(db, {"name": "Plain"}, None) == []
    assert "confidentiality" not in _server(db, "Primary")
