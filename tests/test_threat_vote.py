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

"""Self-consistency vote over several AI generations."""

import asyncio
from unittest.mock import AsyncMock, MagicMock, mock_open, patch

from threat_analysis.ai_engine.ai_runtime import run_stats
from threat_analysis.core.threat_vote import similar, vote
from threat_analysis.server.ai_service import AIService

SQLI = {"title": "SQL injection in product search", "category": "Tampering", "attack_ids": ["T1190"],
        "confidence": 0.8}
SQLI_2 = {"title": "Injected SQL through the search filter", "category": "Tampering",
          "attack_ids": ["T1190.000"], "confidence": 0.9}
FIX = {"title": "Session fixation on login", "category": "Spoofing", "confidence": 0.9}
DOS = {"title": "Flood of search requests exhausts the pool", "category": "Denial of Service"}


def test_similarity_needs_same_category_then_family_or_wording():
    assert similar(SQLI, SQLI_2)
    assert not similar(SQLI, dict(SQLI_2, category="Information Disclosure"))
    assert similar({"title": "Weak TLS ciphers on the gateway", "category": "Information Disclosure"},
                   {"title": "Gateway accepts weak TLS ciphers", "category": "Information Disclosure"})


def test_majority_vote_keeps_consistent_threats_and_tags_them():
    kept = vote([[SQLI, FIX], [SQLI_2, DOS], [SQLI]])
    assert [t["title"] for t in kept] == [SQLI_2["title"]]  # best-grounded member
    assert kept[0]["vote"] == "3/3"
    assert len(vote([[SQLI, FIX], [SQLI_2, DOS], [SQLI]], min_agreement=1)) == 3


def test_two_runs_need_both_and_one_run_is_unchanged():
    assert vote([[SQLI], [FIX]]) == []
    assert vote([[SQLI, FIX]]) == [SQLI, FIX]
    assert vote([]) == []


def test_ai_service_votes_when_configured():
    cfg = "ai_providers: {}\nrag:\n  enabled: false\nthreat_generation:\n  vote_runs: 3\n"
    with patch("os.path.exists", return_value=True), patch("builtins.open", mock_open(read_data=cfg)):
        svc = AIService(config_path="dummy.yaml")

    class Element:
        name, description = "Catalog API", ""

        def __init__(self):
            self.threats = []

    server = Element()
    tm = MagicMock()
    tm.actors, tm.dataflows, tm.boundaries = [], [], {}
    tm.servers = [{"object": server, "name": "Catalog API", "type": "web-server"}]
    tm.tm.description = ""
    svc.ai_online, svc.confidence_threshold, svc.rate_limit_sleep = True, 0, 0
    svc.provider = MagicMock()
    svc.provider.generate_threats = AsyncMock(side_effect=[[SQLI, FIX], [SQLI_2], [SQLI, DOS]])
    svc.provider.generate_threats_batch = AsyncMock(return_value={})
    with patch("threat_analysis.server.ai_service.AIThreatCache") as cache_cls:
        cache_cls.return_value.get.return_value = None
        cache_cls.return_value.hits = cache_cls.return_value.misses = 0
        cache_cls.compute_hash.return_value = "h"
        asyncio.run(svc._enrich_with_ai_threats(tm))
    assert svc.provider.generate_threats.await_count == 3
    svc.provider.generate_threats_batch.assert_not_awaited()
    assert len(server.threats) == 1 and server.threats[0].ai_details["vote"] == "3/3"
    assert "not confirmed by the vote" in run_stats.summary()
