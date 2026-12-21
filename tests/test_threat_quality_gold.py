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

"""The threat quality evaluation (tooling/eval/threat_quality.py) and its reference set.

The reference set (tooling/eval/gold/threats.yaml) lists, per template, threats an
analyst expects and false positives that must not come back. The regression test
runs the rule engine (no LLM) on those templates: no bogus threat may appear, and
recall may not fall below the level measured when the set was written.
"""

import re

import pytest

from tooling.eval import threat_quality as tq

GOLD = tq.load_gold()

# Recall of the rule engine (no LLM) when the reference set was written. Raise a
# floor when a change finds more expected threats; never lower one to pass.
RECALL_FLOOR = {
    "Three_Tier_Architecture": 0.88,
    "Advanced_Cloud_WebApp": 0.88,
    "On-Prem_Enterprise_Network": 0.83,
}


def _threat(target, category, description="", techniques=()):
    return {
        "target": target,
        "stride_category": category,
        "description": description,
        "mitre_techniques": [{"id": t} for t in techniques],
    }


# --- matching ---------------------------------------------------------------

def test_expected_matches_on_technique_or_pattern():
    entry = {"targets": ["DB"], "categories": ["Tampering"], "attack_ids": ["T1190"], "pattern": "sql injection"}
    assert tq.matches_expected(_threat("db", "Tampering", "x", ["T1190"]), entry)
    assert tq.matches_expected(_threat("DB", "Tampering", "SQL injection in search"), entry)
    assert not tq.matches_expected(_threat("DB", "Spoofing", "SQL injection"), entry)
    assert not tq.matches_expected(_threat("Web", "Tampering", "SQL injection"), entry)
    assert not tq.matches_expected(_threat("DB", "Tampering", "weak TLS", ["T1040"]), entry)


def test_bogus_needs_pattern_or_technique():
    by_text = {"target": "^Flow$", "pattern": "unencrypted"}
    assert tq.hits_bogus(_threat("Flow", "Information Disclosure", "Unencrypted channel"), by_text)
    assert not tq.hits_bogus(_threat("Flow 2", "Information Disclosure", "Unencrypted channel"), by_text)
    both = {"target": ".*", "pattern": "sql injection", "attack_id": "T1195"}
    assert tq.hits_bogus(_threat("DB", "Tampering", "SQL injection", ["T1195"]), both)
    assert not tq.hits_bogus(_threat("DB", "Tampering", "SQL injection", ["T1190"]), both)
    assert not tq.hits_bogus(_threat("DB", "Tampering", "anything"), {"target": ".*"})


def test_score_counts_recall_accuracy_and_bogus():
    gold = {
        "expected": [
            {"id": "a", "targets": ["DB"], "categories": ["Tampering"], "attack_ids": ["T1190"], "pattern": "inject"},
            {"id": "b", "targets": ["Web"], "categories": ["Denial of Service"], "attack_ids": ["T1499"]},
        ],
        "bogus": [{"id": "z", "target": "^Web$", "pattern": "unencrypted"}],
    }
    threats = [
        _threat("DB", "Tampering", "Injection on DB", ["T1195"]),  # found by pattern, wrong technique
        _threat("Web", "Information Disclosure", "Unencrypted channel", ["T1040"]),
    ]
    result = tq.score_threats(threats, gold, known_ids={"T1195", "T1040"})
    assert result["recall"] == 0.5
    assert result["technique_accuracy"] == 0.0
    assert result["found"] == ["a"] and result["missed"] == ["b"]
    assert [h["id"] for h in result["bogus_hits"]] == ["z"]
    assert result["invalid_rate"] == 0.0


def test_global_metrics_flag_invalid_and_generic_threats():
    threats = [_threat(n, "Tampering", f"Unpatched software on {n}", ["T1190"]) for n in ("A", "B", "C")]
    threats.append(_threat("D", "Credential Access", "Kerberoasting on D", ["T9999"]))
    m = tq.global_metrics(threats, known_ids={"T1190"})
    assert m["generic_share"] == 0.75
    assert m["invalid_rate"] == 0.25
    assert m["distinct_techniques"] == 2


# --- reference set integrity ------------------------------------------------

@pytest.mark.parametrize("template", sorted(GOLD))
def test_reference_set_names_real_elements_and_ids(template):
    model = (tq.TEMPLATE_ROOT / template / "model.md").read_text(encoding="utf-8")
    known = tq.known_attack_ids()
    ids = [e["id"] for e in GOLD[template].get("expected", []) + GOLD[template].get("bogus", [])]
    assert len(ids) == len(set(ids)), "duplicate entry id"
    for entry in GOLD[template]["expected"]:
        for target in entry["targets"]:
            assert f"**{target}**" in model, f"{entry['id']}: no element named {target!r}"
        assert set(entry["categories"]) <= tq.STRIDE, entry["id"]
        assert set(entry["attack_ids"]) <= known, f"{entry['id']}: unknown ATT&CK ID"
        if entry.get("pattern"):
            re.compile(entry["pattern"])
    for entry in GOLD[template].get("bogus", []):
        re.compile(entry["target"])
        assert entry.get("pattern") or entry.get("attack_id"), entry["id"]


# --- regression on the rule engine ------------------------------------------

@pytest.mark.parametrize("template", sorted(GOLD))
def test_rule_engine_has_no_bogus_threat_and_keeps_recall(template):
    result = tq.score_threats(tq.run_template(template), GOLD[template], tq.known_attack_ids())
    assert result["bogus_hits"] == []
    assert result["invalid_rate"] == 0.0
    assert result["recall"] >= RECALL_FLOOR[template], result["missed"]


def test_ai_run_without_ai_threats_is_refused(monkeypatch):
    """A provider that refuses the key makes the CLI fall back to rules with exit 0;
    the evaluation must not score that as an AI run."""
    import json as _json
    import subprocess as _sp

    out = _json.dumps({"threats": [{"source": "pytm", "description": "x"}]})
    monkeypatch.setattr(tq.subprocess, "run", lambda *a, **k: _sp.CompletedProcess(
        a, 0, stdout=out, stderr="AI problem: AI provider unreachable"))
    with pytest.raises(RuntimeError, match="no AI threat"):
        tq.run_template("Three_Tier_Architecture", ai=True)
    assert tq.run_template("Three_Tier_Architecture", ai=False)[0]["source"] == "pytm"
