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

"""Aviation and radar benchmark harness (component + STRIDE matching, no LLM)."""

import re

import pytest

from tooling.eval import aviation_benchmark as bench

CASES = ["air_traffic", "px4_drone", "radar_network", "ship_radar"]


def _model_names(path):
    return set(re.findall(r"^- \*\*(.+?)\*\*:", path.read_text(encoding="utf-8"), re.MULTILINE))


@pytest.mark.parametrize("case", CASES)
def test_every_paper_component_maps_to_a_model_element(case):
    truth = bench.load_ground_truth(bench.FIXTURES / case)
    patterns = bench._patterns(truth)
    used = {c for t in truth["threats"] for c in t["components"]}
    assert used <= set(patterns), f"components without pattern: {used - set(patterns)}"
    names = _model_names(bench.REPO_ROOT / truth["model"])
    for component, pattern in patterns.items():
        assert any(pattern.search(n) for n in names), f"{component}: no element of the model matches"


def test_air_traffic_project_exists():
    truth = bench.load_ground_truth(bench.FIXTURES / "air_traffic")
    assert (bench.REPO_ROOT / truth["project"] / "main.md").exists()


def test_match_needs_component_and_stride():
    truth = {"case": "c", "title": "t", "component_patterns": {"ADS-B": "ADS-B"},
             "threats": [{"id": "T01", "name": "spoof", "components": ["ADS-B"], "stride": ["Spoofing"]}]}
    hit = {"target": "ADS-B-Out (Aircraft)", "stride_category": "Spoofing", "description": "x"}
    wrong_stride = {"target": "ADS-B-Out", "stride_category": "Tampering", "description": "x"}
    wrong_target = {"target": "SSR-Reply", "stride_category": "Spoofing", "description": "ADS-B"}
    r = bench.score_case(truth, [wrong_stride, wrong_target, hit])
    assert (r.found, r.expected, r.useful, r.threats) == (1, 1, 1, 3)
    assert r.entries[0].by.startswith("ADS-B-Out (Aircraft) [Spoofing]")


def test_rules_only_floor():
    """Every expected threat is found by the rules alone; a drop means a rule regressed."""
    floor = {"air_traffic": 49, "px4_drone": 28, "radar_network": 6, "ship_radar": 7}
    for case, minimum in floor.items():
        result = bench.run_case(bench.FIXTURES / case, use_ai=False, with_project=False)[0]
        assert result.found >= minimum, f"{case}: {result.found} < {minimum}"
