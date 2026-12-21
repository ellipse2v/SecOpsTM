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
        if not truth.get("held_out"):
            assert "spacesec26-67.pdf" in truth["source"]
        assert "http" in truth["source"]  # every case cites where its ground truth comes from
        assert truth.get("attack") or truth.get("sparta")
    viasat = bench.load_ground_truth(bench.FIXTURES / "viasat_kasat")
    assert len(viasat["attack"]) == 27  # Table IV of the paper


def test_viasat_regression_floor(monkeypatch):
    """Without LLM: 13/27 ATT&CK techniques since the management server rules of 2026-12-08.
    Raise the floor as rules land."""
    monkeypatch.setattr(sys, "argv", [sys.argv[0]])
    result = bench.run_case(bench.FIXTURES / "viasat_kasat", use_ai=False)
    assert result.attack_paths > 0
    assert len(result.attack.found) >= 27


def test_sparta_regression_floors(monkeypatch):
    """Without LLM, SPARTA view of the GDAF paths (2026-12-12): Viasat 8/8 (main was 1/8,
    precision 17%), DEF CON 30 11/11 (main 2/11, 20%). Precision must not fall back."""
    monkeypatch.setattr(sys, "argv", [sys.argv[0]])
    viasat = bench.run_case(bench.FIXTURES / "viasat_kasat", use_ai=False).sparta
    assert len(viasat.found) >= 8
    assert viasat.precision >= 0.5
    defcon = bench.run_case(bench.FIXTURES / "defcon30_memory", use_ai=False).sparta
    assert len(defcon.found) >= 11
    assert defcon.precision >= 0.35


def test_held_out_space_cases_are_frozen_and_scored(monkeypatch):
    """Held-out cases (2026-12-12), first run without LLM, before any rule written for them:
    ROSAT 1998 ATT&CK 7/9 (precision 13%), SPARTA 2/4 (only the two deprecated impacts);
    OPS-SAT CYSAT 2023 SPARTA 1/6 (LM-0002). Floors only: never tune rules on these cases."""
    monkeypatch.setattr(sys, "argv", [sys.argv[0]])
    for name in ("rosat_1998", "opssat_cysat2023"):
        assert bench.load_ground_truth(bench.FIXTURES / name)["held_out"] is True
    rosat = bench.run_case(bench.FIXTURES / "rosat_1998", use_ai=False)
    assert len(rosat.attack.found) >= 7
    assert len(rosat.sparta.found) >= 2
    opssat = bench.run_case(bench.FIXTURES / "opssat_cysat2023", use_ai=False)
    assert len(opssat.sparta.found) >= 1
