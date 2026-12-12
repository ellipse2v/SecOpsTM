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
from unittest.mock import AsyncMock, MagicMock, patch

from threat_analysis.core.system_review import describe_architecture, review_system
from threat_analysis.core.threat_knowledge import PER_COMPONENT, reference_section, select_cards

COMPONENTS = [
    {"name": "Client", "type": "Actor", "trust_boundary": "Internet (UNTRUSTED)",
     "outbound_flows": "  - Client → Scores [HTTPS]", "attack_candidate_ids": ["T1078"]},
    {"name": "Scores", "type": "database", "trust_boundary": "Cloud (TRUSTED)", "is_public": True,
     "inbound_flows": "  - Client → Scores [HTTPS]", "outbound_flows": "  None",
     "attack_candidate_ids": ["T1565"]},
]


OK = {"covered": False}


def _threat(title="Forged score", component="scores", **extra):
    return {"component": component, "category": "Tampering", "title": title, "description": "d", **extra}


def _review(proposals, verdicts, wider=({"threats": []},)):
    """The first round, then the wider round, which answers ``wider``."""
    provider = MagicMock()
    provider.generate_json = AsyncMock(
        side_effect=[{"threats": proposals}, {"verdicts": verdicts}, *wider, {"verdicts": []}])
    rules = [{"component": "Scores", "stride_category": "Denial of Service", "description": "flood"}]
    return provider, asyncio.run(review_system(provider, "Game", {}, COMPONENTS, rules))


def test_useful_threat_is_kept_with_a_candidate_technique_only():
    provider, kept = _review([_threat()], [{**OK, "n": 0, "useful": 3, "attack_ids": ["T1565", "T1190"]}])
    assert [(t["component"], t["attack_ids"], t["confidence"]) for t in kept] == [("Scores", ["T1565"], 0.9)]
    propose, judge = provider.generate_json.await_args_list[:2]
    assert "Scores | Denial of Service | flood" in propose.args[0]
    assert judge.kwargs["review"] is True


def test_reviewer_rejects_covered_useless_and_unjudged_threats():
    _, kept = _review(
        [_threat("a"), _threat("b"), _threat("unjudged"), _threat("d")],
        [{**OK, "n": 0, "useful": 3, "covered": True}, {**OK, "n": 1, "useful": 1},
         {**OK, "n": 3, "useful": "2"}],
    )
    assert [t["title"] for t in kept] == ["d"]


def test_only_the_five_best_ranked_are_kept_in_order():
    order = [6, 4, 2, 0, 1, 3, 5, 2]  # a repeated entry is ignored
    _, kept = _review([_threat(str(n)) for n in range(7)], [{**OK, "n": n, "useful": 2} for n in order])
    assert [t["title"] for t in kept] == ["6", "4", "2", "0", "1"]


def test_code_drops_unknown_component_category_and_invented_identifiers():
    provider, kept = _review(
        [_threat(component="Billing"), _threat(category="Fraud"), _threat(evidence="CVE-2024-12345"),
         _threat(evidence="CVE-2024-XXXX")], [],
    )
    assert kept == []
    # Nothing left to judge, then the wider proposal round, which brings nothing either.
    assert provider.generate_json.await_count == 2


def test_unreadable_answer_is_asked_again_once():
    provider = MagicMock()
    provider.generate_json = AsyncMock(return_value={})
    assert asyncio.run(review_system(provider, "Game", {}, COMPONENTS, [])) == []
    assert provider.generate_json.await_count == 2


def test_a_wider_round_follows_with_places_of_its_own():
    wider = ({"threats": [_threat(f"Physical {n}", category="Denial of Service") for n in range(6)]},
             {"verdicts": [{**OK, "n": n, "useful": 2} for n in range(6)]})
    provider, kept = _review([_threat("Replayed score")], [{**OK, "n": 0, "useful": 2}], wider=wider)
    # The first round kept one: the wider round gets WIDER_PLACES (4) places.
    assert [t["title"] for t in kept] == ["Replayed score", "Physical 0", "Physical 1", "Physical 2", "Physical 3"]
    wider_prompt = provider.generate_json.await_args_list[2].args[0]
    assert "Replayed score" in wider_prompt and "physical access to the sites" in wider_prompt
    first_prompt = provider.generate_json.await_args_list[0].args[0]
    assert "<<widen>>" not in first_prompt and "physical access to the sites" not in first_prompt


def test_the_wider_round_gets_every_place_when_the_first_kept_nothing():
    wider = ({"threats": [_threat(f"Physical {n}") for n in range(6)]},
             {"verdicts": [{**OK, "n": n, "useful": 2} for n in range(6)]})
    _, kept = _review([_threat("Weak")], [{**OK, "n": 0, "useful": 1}], wider=wider)
    assert len(kept) == 5


def test_a_threat_that_starts_from_a_compromised_component_is_dropped():
    _, kept = _review(
        [_threat("Fake clearances", description="Commands sent from the compromised VCS. Then more."),
         _threat("Compromised vendor update", description="The supplier ships a tampered build."),
         _threat("Forged score", description="A player sends a forged score.")],
        [{**OK, "n": 0, "useful": 2}, {**OK, "n": 1, "useful": 2}],
    )
    assert [t["title"] for t in kept] == ["Compromised vendor update", "Forged score"]



def test_a_threat_that_names_the_component_it_first_compromises_is_dropped():
    from threat_analysis.core.system_review import check_proposals
    components = {"scores": {"name": "Scores"}, "client": {"name": "Client"}}
    raw = {"threats": [
        _threat("Forged lighting", description="An attacker who compromises the Scores (which feeds X) injects data."),
        _threat("Kerberos abuse", description="Scores talks to Client; if Scores is compromised, it pivots."),
        _threat("Stolen phone", description="An attacker who compromises a player's phone sends scores."),
        _threat("Bad update", description="An attacker who compromises the vendor pipeline ships Scores code."),
    ]}
    kept = check_proposals(raw, components, 10)
    assert [t["title"] for t in kept] == ["Stolen phone", "Bad update"]


def test_architecture_lists_each_flow_once():
    text = describe_architecture("Game", {"system_description": "A game"}, COMPONENTS)
    assert text.count("Client → Scores") == 1
    assert "internet-facing" in text and "None" not in text


def test_reference_cards_closest_to_the_components_come_first():
    class Embeddings:
        """Two axes: texts about cache, everything else."""
        def embed_documents(self, texts):
            return [[1.0, 0.0] if "cache" in t.lower() else [0.0, 1.0] for t in texts]

    cards = select_cards("Shop", [{"name": "Edge Cache", "type": "cdn"}], Embeddings())
    assert any("cache" in (c["name"] + c["text"]).lower() for c in cards)
    assert len(cards) <= 2 * PER_COMPONENT


def test_reference_cards_are_optional():
    assert reference_section("Shop", [], {"embedding": {"provider": "google"}}) == "- none"
    with patch("threat_analysis.ai_engine.embedding_factory.get_embeddings", side_effect=ImportError("no model")):
        assert reference_section("Shop", [], {}) == "- none"


def test_reviewer_flaws_reject_a_proposal():
    _, kept = _review(
        [_threat("from a hacked box"), _threat("invented write access"), _threat("same on another box"),
         _threat("sound")],
        [{**OK, "n": 0, "useful": 3, "flaw": "compromised_start"},
         {**OK, "n": 1, "useful": 3, "flaw": "invented_fact"},
         {**OK, "n": 2, "useful": 3, "flaw": "duplicate"}, {**OK, "n": 3, "useful": 2, "flaw": "None"}],
    )
    assert [t["title"] for t in kept] == ["sound"]


def test_more_proposals_are_asked_than_threats_kept():
    provider = MagicMock()
    provider.generate_json = AsyncMock(return_value={})
    asyncio.run(review_system(provider, "Game", {}, COMPONENTS, [], limit=7))
    assert "At most 10," in " ".join(provider.generate_json.await_args_list[0].args[0].split())


def test_a_dropped_proposal_logs_what_the_llm_named(caplog):
    caplog.set_level("INFO", logger="threat_analysis.core.system_review")
    _review([_threat(component="Billing")], [])
    assert "component='Billing'" in caplog.text


def test_cached_review_is_stale_when_the_limit_changes(tmp_path):
    from threat_analysis.core.ai_cache import AIThreatCache
    from threat_analysis.server.ai_service import AIService

    service = AIService.__new__(AIService)
    service.ai_config, service.provider, service.profile = {}, MagicMock(), "quality"
    service._ai_semaphore = asyncio.Semaphore(1)
    model = MagicMock()
    model.tm.name = "Game"
    keys = []
    cache = MagicMock(spec=AIThreatCache)
    cache.get.side_effect = lambda key: keys.append(key) or []
    for limit in (3, 5):
        asyncio.run(service._review_system(model, {}, [], [], cache, limit))
    assert keys[0] != keys[1]


def test_a_failure_of_the_wider_round_gets_no_technique():
    wider = ({"threats": [_threat("Cut fibre", adversary="false"), _threat("Cable cut on purpose", adversary=True)]},
             {"verdicts": [{**OK, "n": n, "useful": 2, "attack_ids": ["T1565"]} for n in range(2)]})
    _, kept = _review([_threat("Weak")], [{**OK, "n": 0, "useful": 1}], wider=wider)
    assert [(t["title"], t["attack_ids"]) for t in kept] == [("Cut fibre", []), ("Cable cut on purpose", ["T1565"])]


def test_threats_of_other_levels_are_known_to_both_rounds_and_the_judge():
    provider = MagicMock()
    provider.generate_json = AsyncMock(side_effect=[{"threats": []}] * 4)
    elsewhere = ["- main | Fibre | Denial of Service | Cut fibre to the remote tower"]
    asyncio.run(review_system(provider, "Game", {}, COMPONENTS, [], elsewhere=elsewhere))
    prompts = [c.args[0] for c in provider.generate_json.await_args_list]
    assert prompts and all("Cut fibre to the remote tower" in p and "other levels of the same project" in p
                           for p in prompts)


def test_cached_review_is_stale_when_other_levels_reported_more(tmp_path):
    from threat_analysis.core.ai_cache import AIThreatCache
    from threat_analysis.server.ai_service import AIService

    service = AIService.__new__(AIService)
    service.ai_config, service.provider, service.profile = {}, MagicMock(), "quality"
    service._ai_semaphore = asyncio.Semaphore(1)
    model = MagicMock()
    model.tm.name = "Game"
    keys = []
    cache = MagicMock(spec=AIThreatCache)
    cache.get.side_effect = lambda key: keys.append(key) or []
    for project in ([], ["- main | Fibre | Denial of Service | Cut fibre"]):
        asyncio.run(service._review_system(model, {}, [], [], cache, 5, list(project)))
    assert keys[0] != keys[1]


def test_a_level_adds_its_threats_to_the_project_list():
    from threat_analysis.core.ai_cache import AIThreatCache
    from threat_analysis.server.ai_service import AIService

    service = AIService.__new__(AIService)
    service.ai_config, service.provider, service.profile = {}, MagicMock(), "quality"
    model = MagicMock()
    model.tm.name = "Tower"
    element = MagicMock()
    element.threats = []
    cache = MagicMock(spec=AIThreatCache)
    cache.get.return_value = [{**_threat("Cut fibre", component="Scores", category="Denial of Service"),
                               "attack_ids": [], "confidence": 0.9}]
    project = ["- main | X | Tampering | Old one"]
    asyncio.run(service._review_system(model, {}, [(element, {"name": "Scores"})], [], cache, 5, project))
    assert project == ["- main | X | Tampering | Old one", "- Tower | Scores | Denial of Service | Cut fibre"]
    assert len(element.threats) == 1
