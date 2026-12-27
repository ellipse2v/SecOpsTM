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

"""Tests for threat_analysis/core/actor_profiles.py and `profile:` actors in GDAF."""

from types import SimpleNamespace

import yaml

from threat_analysis.core import actor_profiles
from threat_analysis.core.gdaf_engine import GDAFEngine

# The 30 techniques of the Microsoft ARTEX table (2026-11-25).
MICROSOFT_ARTEX_TTPS = {
    "T1588.007", "T1588.002", "T1595.001", "T1595.002", "T1595.003", "T1594",
    "T1190", "T1078", "T1078.004", "T1199", "T1059", "T1651", "T1505.003",
    "T1098.001", "T1098.003", "T1110.001", "T1110.003", "T1552.001", "T1003.008",
    "T1552.005", "T1558.003", "T1003.006", "T1087.004", "T1087.002", "T1580",
    "T1021", "T1213.006", "T1530", "T1090", "T1102.002",
}


def test_artex_profile_matches_microsoft_table():
    profile = actor_profiles.get("artex")
    assert profile is not None
    assert set(profile["known_ttps"]) == MICROSOFT_ARTEX_TTPS
    assert len(profile["known_ttps"]) == 30
    assert profile["kind"] == "tool"  # a framework used by several groups, not a group
    assert profile["sources"]
    assert "defense-evasion" not in profile["capable_tactics"]


def test_get_is_case_insensitive_and_returns_a_copy():
    a = actor_profiles.get("ARTEX")
    a["known_ttps"].clear()
    assert actor_profiles.get("artex")["known_ttps"]
    assert "artex" in actor_profiles.available()


def test_expand_fills_from_profile_and_entry_keys_win():
    actors = actor_profiles.expand_actors(
        [{"profile": "artex", "id": "TA-X", "entry_preference": "internal"},
         {"id": "plain", "objectives": ["o1"]}],
        ["o1", "o2"],
    )
    assert actors[0]["id"] == "TA-X"
    assert actors[0]["entry_preference"] == "internal"
    assert actors[0]["objectives"] == ["o1", "o2"]  # default: every objective
    assert actors[0]["profile"] == "artex"
    assert "T1190" in actors[0]["known_ttps"]
    assert actors[1] == {"id": "plain", "objectives": ["o1"]}


def test_expand_keeps_declared_objectives():
    actors = actor_profiles.expand_actors([{"profile": "artex", "objectives": ["o2"]}], ["o1", "o2"])
    assert actors[0]["objectives"] == ["o2"]


def test_unknown_profile_is_dropped():
    # Kept, it would have known_ttps missing, which GDAF reads as "every technique".
    assert actor_profiles.expand_actors([{"profile": "nope"}], ["o1"]) == []


def _hop(asset, lead, enablers=()):
    return SimpleNamespace(asset_name=asset, techniques=[SimpleNamespace(id=lead)], enablers=list(enablers))


def test_exposure_counts_leads_enablers_and_families():
    sc1 = SimpleNamespace(scenario_id="s1", actor_id="a", objective_name="o", entry_point="e",
                          target_asset="db", risk_level="HIGH",
                          hops=[_hop("web", "T1190"), _hop("db", "T1021.002")])
    sc2 = SimpleNamespace(scenario_id="s2", actor_id="a", objective_name="o", entry_point="e",
                          target_asset="db", risk_level="LOW",
                          hops=[_hop("web", "T1566"), _hop("db", "T1005", enablers=["T1110.003"])])
    r = actor_profiles.exposure([sc1, sc2], ["T1190", "T1021", "T1110.003"])
    assert r["hops_total"] == 4
    assert r["hops_exposed"] == 3
    assert r["fully_exposed_paths"] == 1
    assert r["paths"][0]["fully_exposed"] is True
    assert r["paths"][1]["steps"] == ["db: T1110.003"]
    assert r["techniques_used"]["T1021.002"] == 1


def test_gdaf_engine_expands_profile_actor(tmp_path):
    ctx = {
        "attack_objectives": [{"id": "obj1", "name": "DB", "target_asset_names": ["Database"]},
                              {"id": "obj2", "name": "Web", "target_asset_names": ["Web"]}],
        "threat_actors": [{"profile": "artex"}],
    }
    path = tmp_path / "ctx.yaml"
    path.write_text(yaml.safe_dump(ctx), encoding="utf-8")
    model = SimpleNamespace(actors=[], servers=[], boundaries={}, dataflows=[])
    engine = GDAFEngine(model, str(path))
    actor = engine.context["threat_actors"][0]
    assert actor["id"] == "TA-ARTEX"
    assert actor["objectives"] == ["obj1", "obj2"]
    assert len(actor["known_ttps"]) == 30
