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

"""System-level LLM review: propose, check, judge (core/system_review.py)."""

import asyncio
from unittest.mock import AsyncMock, MagicMock

from threat_analysis.core.system_review import describe_architecture, review_system

COMPONENTS = [
    {"name": "Client", "type": "Actor", "trust_boundary": "Internet (UNTRUSTED)",
     "outbound_flows": "  - Client → Scores [HTTPS]", "attack_candidate_ids": ["T1078"]},
    {"name": "Scores", "type": "database", "trust_boundary": "Cloud (TRUSTED)", "is_public": True,
     "inbound_flows": "  - Client → Scores [HTTPS]", "outbound_flows": "  None",
     "attack_candidate_ids": ["T1565"]},
]


OK = {"covered": False, "starts_inside": False}


def _threat(title="Forged score", component="scores", **extra):
    return {"component": component, "category": "Tampering", "title": title, "description": "d", **extra}


def _review(proposals, verdicts):
    provider = MagicMock()
    provider.generate_json = AsyncMock(side_effect=[{"threats": proposals}, {"verdicts": verdicts}])
    rules = [{"component": "Scores", "stride_category": "Denial of Service", "description": "flood"}]
    return provider, asyncio.run(review_system(provider, "Game", {}, COMPONENTS, rules))


def test_useful_threat_is_kept_with_a_candidate_technique_only():
    provider, kept = _review([_threat()], [{**OK, "n": 0, "useful": 3, "attack_ids": ["T1565", "T1190"]}])
    assert [(t["component"], t["attack_ids"], t["confidence"]) for t in kept] == [("Scores", ["T1565"], 0.9)]
    propose, judge = provider.generate_json.await_args_list
    assert "Scores | Denial of Service | flood" in propose.args[0]
    assert judge.kwargs["review"] is True


def test_reviewer_rejects_covered_useless_and_unjudged_threats():
    _, kept = _review(
        [_threat("a"), _threat("b"), _threat("unjudged"), _threat("d"), _threat("e")],
        [{**OK, "n": 0, "useful": 3, "covered": True}, {**OK, "n": 1, "useful": 1},
         {**OK, "n": 3, "useful": "2"}, {**OK, "n": 4, "useful": 3, "starts_inside": True}],
    )
    assert [t["title"] for t in kept] == ["d"]


def test_code_drops_unknown_component_category_and_invented_identifiers():
    provider, kept = _review(
        [_threat(component="Billing"), _threat(category="Fraud"), _threat(evidence="CVE-2024-12345"),
         _threat(evidence="CVE-2024-XXXX")], [],
    )
    assert kept == []
    assert provider.generate_json.await_count == 1  # nothing left to judge


def test_unreadable_answer_is_asked_again_once():
    provider = MagicMock()
    provider.generate_json = AsyncMock(return_value={})
    assert asyncio.run(review_system(provider, "Game", {}, COMPONENTS, [])) == []
    assert provider.generate_json.await_count == 2


def test_architecture_lists_each_flow_once():
    text = describe_architecture("Game", {"system_description": "A game"}, COMPONENTS)
    assert text.count("Client → Scores") == 1
    assert "internet-facing" in text and "None" not in text
