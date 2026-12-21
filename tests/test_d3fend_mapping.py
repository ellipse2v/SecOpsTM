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

"""Tests for threat_analysis/core/d3fend_mapping.py and its data file."""

import json
from pathlib import Path

from threat_analysis.core import d3fend_mapping as d3f
from threat_analysis.core.mitre_mapping_module import MitreMapping

DATA = Path(__file__).resolve().parent.parent / "threat_analysis" / "external_data" / "d3fend_attack_mapping.json"
TACTICS = {"Model", "Harden", "Detect", "Isolate", "Deceive", "Evict", "Restore"}


def test_data_file_is_consistent():
    data = json.loads(DATA.read_text(encoding="utf-8"))
    cms = data["countermeasures"]
    assert len(cms) >= 250
    assert all(v["tactic"] in TACTICS for v in cms.values())
    assert len(data["attack_to_d3fend"]) >= 400
    for table in ("attack_to_d3fend", "attack_to_d3fend_via_mitigations"):
        for tech, ids in data[table].items():
            assert tech.startswith("T"), tech
            assert ids and set(ids) <= set(cms), tech


def test_countermeasures_for_known_technique():
    result = d3f.countermeasures_for("T1110")
    ids = [c["id"] for c in result]
    assert "D3-MFA" in ids and "D3-SPP" in ids
    assert len(ids) == len(set(ids))
    mfa = next(c for c in result if c["id"] == "D3-MFA")
    assert mfa["url"] == "https://d3fend.mitre.org/technique/d3f:Multi-factorAuthentication/"
    assert mfa["tactic"] == "Harden"


def test_limit_mixes_tactics():
    result = d3f.countermeasures_for("T1110", limit=3)
    assert len(result) == 3
    assert len({c["tactic"] for c in result}) == 3


def test_links_from_both_sources_rank_first():
    # D3-MFA is linked to T1110 directly and through M1032 (MFA): it must
    # outrank countermeasures that only one source links.
    ranked = [c["id"] for c in d3f.countermeasures_for("T1110")]
    single = [c for c, n in d3f._sources("T1110").items() if n == 1]
    assert single
    assert ranked.index("D3-MFA") < min(ranked.index(c) for c in single)


def test_subtechnique_falls_back_to_parent():
    data = json.loads(DATA.read_text(encoding="utf-8"))
    sub = "T1059.999"
    assert sub not in data["attack_to_d3fend"]
    assert d3f.countermeasures_for(sub) == d3f.countermeasures_for("T1059")


def test_unknown_technique_gives_nothing():
    assert d3f.countermeasures_for("T9999") == []
    assert d3f.countermeasures_for("") == []
    assert d3f.countermeasure("D3-NOPE") is None


def test_rank_for_paths_counts_paths():
    paths = [["T1110", "T1078"], ["T1110"], ["T1486"]]
    ranked = d3f.rank_for_paths(paths, limit=3)
    assert ranked[0]["paths"] >= 2
    assert all(c["total_paths"] == 3 for c in ranked)
    assert [c["paths"] for c in ranked] == sorted((c["paths"] for c in ranked), reverse=True)


def test_mitre_mapping_uses_technique_level_d3fend():
    details = MitreMapping()._technique_details("T1110")
    d3fend = details["defend_mitigations"]
    assert 0 < len(d3fend) <= 6
    assert all(c["source"] == "d3fend-attack" and c["id"].startswith("D3-") for c in d3fend)
    assert {"id", "name", "tactic", "description", "url_friendly_name"} <= set(d3fend[0])
