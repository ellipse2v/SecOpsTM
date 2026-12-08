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

"""Scoring and regression floor for the SpaceSec 2026 benchmark (no LLM)."""

import sys

import pytest

from tooling.eval import spacesec_benchmark as bench


def test_score_counts_recall_and_precision():
    s = bench.score({"T1", "T2", "T3", "T4"}, {"T1", "T2", "T9"})
    assert s.found == ["T1", "T2"]
    assert s.missed == ["T3", "T4"]
    assert s.recall == 0.5
    assert s.precision == pytest.approx(0.667, abs=1e-3)


def test_score_without_ground_truth_is_none():
    assert bench.score(set(), {"T1"}) is None


def test_deprecated_sparta_impact_matches_any_current_impact_technique():
    s = bench.score({"IMP-0002", "EX-0016"}, {"IMP-0010", "EX-0016"}, impact_ids={"IMP-0010"})
    assert s.recall == 1.0
    assert s.precision == 1.0
    s = bench.score({"IMP-0002"}, {"EX-0016"}, impact_ids=set())
    assert s.recall == 0.0


def test_subtechniques_count_for_their_parent():
    assert bench.base_attack_id("T1542.003") == "T1542"


def test_every_case_has_a_model_and_a_sourced_ground_truth():
    cases = [p for p in bench.FIXTURES.iterdir() if p.is_dir()]
    assert {p.name for p in cases} >= {"viasat_kasat", "defcon30_memory"}
    for case in cases:
        truth = bench.load_ground_truth(case)
        model = bench.REPO_ROOT / truth["model"]
        assert model.exists() and model.parent.parent.name == "threatModel_Template"
        assert "spacesec26-67.pdf" in truth["source"]
        assert truth.get("attack") or truth.get("sparta")
    viasat = bench.load_ground_truth(bench.FIXTURES / "viasat_kasat")
    assert len(viasat["attack"]) == 27  # Table IV of the paper


def test_viasat_regression_floor(monkeypatch):
    """Without LLM: 10/27 ATT&CK techniques. It was 11 until 2026-12-07, with T1070 from a generic
    rule that fired on every server. Raise the floor as rules land."""
    monkeypatch.setattr(sys, "argv", [sys.argv[0]])
    result = bench.run_case(bench.FIXTURES / "viasat_kasat", use_ai=False)
    assert result.attack_paths > 0
    assert len(result.attack.found) >= 10
