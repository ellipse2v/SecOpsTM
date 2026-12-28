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

import asyncio
from types import SimpleNamespace
import json
import pytest
from unittest.mock import MagicMock, AsyncMock, patch, mock_open

from threat_analysis.server.ai_service import AIService

AI_CONFIG_WITH_RAG = """
ai_providers:
  mistral:
    enabled: true
    model: "mistral-small-latest"
rag:
  enabled: true
"""

AI_CONFIG_WITHOUT_PROVIDER = """
ai_providers: {}
rag:
  enabled: true
"""

@pytest.fixture
def ai_service():
    with patch("os.path.exists", return_value=True):
        with patch("builtins.open", mock_open(read_data=AI_CONFIG_WITH_RAG)):
            return AIService(config_path="dummy_config.yaml")

def test_init_ai(ai_service):
    async def _run():
        with patch("threat_analysis.server.ai_service.LiteLLMProvider") as mock_provider_class, \
             patch("threat_analysis.server.ai_service.RAGThreatGenerator") as mock_rag:

            mock_provider = MagicMock()
            mock_provider.check_connection = AsyncMock(return_value=True)
            mock_provider_class.return_value = mock_provider

            await ai_service.init_ai()

            assert ai_service.ai_online is True
            mock_provider.check_connection.assert_awaited_once()
            mock_rag.assert_called_once()
    asyncio.run(_run())


def test_init_ai_force_disable_rag_skips_rag_even_when_enabled_in_config():
    """--no-rag must skip RAGThreatGenerator entirely, even with rag.enabled: true —
    used to test AI enrichment with/without RAG, and to speed up iteration (RAG
    cold-start — chromadb + embeddings — can take minutes).
    """
    async def _run():
        with patch("os.path.exists", return_value=True):
            with patch("builtins.open", mock_open(read_data=AI_CONFIG_WITH_RAG)):
                ai_service = AIService(config_path="dummy_config.yaml", force_disable_rag=True)

        with patch("threat_analysis.server.ai_service.LiteLLMProvider") as mock_provider_class, \
             patch("threat_analysis.server.ai_service.RAGThreatGenerator") as mock_rag:

            mock_provider = MagicMock()
            mock_provider.check_connection = AsyncMock(return_value=True)
            mock_provider_class.return_value = mock_provider

            await ai_service.init_ai()

            mock_rag.assert_not_called()
            assert ai_service.rag_generator is None
    asyncio.run(_run())

def test_init_ai_without_provider_does_not_load_rag(monkeypatch):
    """No provider (no key set): RAG would never be queried, so chromadb and the
    embedding model must not be loaded (tens of seconds on a first run)."""
    for var in ("NVIDIA_NIM_API_KEY", "MISTRAL_API_KEY", "SECOPSTM_FORCE_PROVIDER"):
        monkeypatch.delenv(var, raising=False)

    async def _run():
        with patch("os.path.exists", return_value=True):
            with patch("builtins.open", mock_open(read_data=AI_CONFIG_WITHOUT_PROVIDER)):
                ai_service = AIService(config_path="dummy_config.yaml")

        with patch("threat_analysis.server.ai_service.LiteLLMProvider") as mock_provider_class, \
             patch("threat_analysis.server.ai_service.RAGThreatGenerator") as mock_rag:
            mock_provider = MagicMock()
            mock_provider.check_connection = AsyncMock(return_value=False)
            mock_provider_class.return_value = mock_provider

            await ai_service.init_ai()

            mock_rag.assert_not_called()
    asyncio.run(_run())


def test_generate_markdown_from_prompt(ai_service):
    async def _run():
        ai_service.ai_online = True
        ai_service.provider = MagicMock()

        async def mock_gen(**kwargs):
            yield "chunk 1 "
            yield "chunk 2"

        ai_service.provider.generate_markdown.return_value = mock_gen()

        chunks = []
        async for chunk in ai_service.generate_markdown_from_prompt("test prompt", "existing markdown"):
            chunks.append(chunk)

        assert chunks == ["chunk 1 ", "chunk 2"]
        ai_service.provider.generate_markdown.assert_called_once()
    asyncio.run(_run())

def test_generate_markdown_from_prompt_sync(ai_service):
    ai_service.ai_online = True
    ai_service.provider = MagicMock()

    async def mock_gen(**kwargs):
        yield "chunk 1 "
        yield "chunk 2"

    ai_service.provider.generate_markdown.return_value = mock_gen()

    chunks = list(ai_service.generate_markdown_from_prompt_sync("test prompt"))
    assert chunks == ["chunk 1 ", "chunk 2"]

def test_enrich_with_ai_threats(ai_service):
    async def _run():
        ai_service.ai_online = True
        ai_service.provider = MagicMock()
        ai_service.provider.check_connection = AsyncMock(return_value=True)

        class MockElement:
            def __init__(self, name, description, stereotype):
                self.name = name
                self.description = description
                self.stereotype = stereotype
                self.threats = []

        actor = MockElement("Actor 1", "Actor desc", "Actor")

        # Mock threat model
        threat_model = MagicMock()
        threat_model.actors = [{'object': actor}]
        threat_model.servers = []
        threat_model.dataflows = []
        threat_model.tm.description = "System desc"

        threat_payload = {
            "title": "SQLi",
            "description": "SQL injection",
            "category": "Information Disclosure",
            "likelihood": "high",
            "business_impact": {"severity": "critical", "details": "bad"},
        }
        # Batch path (default): generate_threats_batch returns name→threats dict
        ai_service.provider.generate_threats_batch = AsyncMock(
            return_value={"Actor 1": [threat_payload]}
        )
        # Individual fallback path kept for completeness
        ai_service.provider.generate_threats = AsyncMock(return_value=[threat_payload])

        await ai_service._enrich_with_ai_threats(threat_model)

        assert len(actor.threats) == 1
        assert "SQLi" in actor.threats[0].description
    asyncio.run(_run())


def test_enrich_with_ai_threats_batch_truncation_retries_as_smaller_batches(ai_service):
    """A whole-batch failure (empty dict — a max_tokens truncation on a multi-component
    response, per docs/evaluation.md) must retry as smaller batches, which get a
    proportionally bigger per-component token share from generate_threats_batch's
    own provider-max floor, before dropping to one call per component.
    """
    async def _run():
        ai_service.ai_online = True
        ai_service.provider = MagicMock()
        ai_service.provider.check_connection = AsyncMock(return_value=True)

        class MockElement:
            def __init__(self, name):
                self.name = name
                self.description = ""
                self.stereotype = "Actor"
                self.threats = []

        actors = [MockElement(f"Actor {i}") for i in range(1, 5)]  # 4 -> one batch of 4
        threat_model = MagicMock()
        threat_model.actors = [{'object': a} for a in actors]
        threat_model.servers = []
        threat_model.dataflows = []
        threat_model.tm.description = "System desc"

        threat_payload = {"title": "SQLi", "description": "SQL injection", "category": "Tampering"}

        async def mock_batch(components, context):
            if len(components) == 4:
                return {}  # simulates the full 4-component batch getting truncated
            return {c["name"]: [dict(threat_payload)] for c in components}

        ai_service.provider.generate_threats_batch = AsyncMock(side_effect=mock_batch)
        ai_service.provider.generate_threats = AsyncMock(return_value=[threat_payload])

        await ai_service._enrich_with_ai_threats(threat_model)

        for actor in actors:
            assert len(actor.threats) == 1, f"{actor.name} got no threat"
        # 1 failed 4-component call + 2 successful 2-component retries
        assert ai_service.provider.generate_threats_batch.call_count == 3
        # the smaller retries must have succeeded — no need for the 1-by-1 fallback
        ai_service.provider.generate_threats.assert_not_called()
    asyncio.run(_run())


def test_enrich_with_ai_threats_batch_partial_miss_falls_back_individually(ai_service):
    """When the LLM response only covers some of the batch's components (the same
    truncation failure mode, just cut off mid-list instead of before the first valid
    entry), the missing ones must be retried individually — not cached as threat-free.
    """
    async def _run():
        ai_service.ai_online = True
        ai_service.provider = MagicMock()
        ai_service.provider.check_connection = AsyncMock(return_value=True)

        class MockElement:
            def __init__(self, name):
                self.name = name
                self.description = ""
                self.stereotype = "Actor"
                self.threats = []

        actors = [MockElement(f"Actor {i}") for i in range(1, 4)]
        threat_model = MagicMock()
        threat_model.actors = [{'object': a} for a in actors]
        threat_model.servers = []
        threat_model.dataflows = []
        threat_model.tm.description = "System desc"

        threat_payload = {"title": "SQLi", "description": "SQL injection", "category": "Tampering"}
        individual_payload = {"title": "XSS", "description": "Reflected XSS", "category": "Tampering"}

        # "Actor 3" is missing from the batch response — as if truncated mid-list.
        ai_service.provider.generate_threats_batch = AsyncMock(
            return_value={"Actor 1": [threat_payload], "Actor 2": [threat_payload]}
        )
        ai_service.provider.generate_threats = AsyncMock(return_value=[individual_payload])

        await ai_service._enrich_with_ai_threats(threat_model)

        assert len(actors[0].threats) == 1
        assert len(actors[1].threats) == 1
        assert len(actors[2].threats) == 1
        assert "XSS" in actors[2].threats[0].description
        ai_service.provider.generate_threats.assert_awaited_once()
    asyncio.run(_run())


def test_enrich_with_ai_threats_missing_title_falls_back_consistently(ai_service, caplog):
    """A threat dict missing 'title' (the LLM occasionally drops it under batch token
    pressure) must still get a sensible SID/description, and the 'Added AI threat ...'
    log line must show that same fallback — not the raw None from threat_json.get('title').
    """
    async def _run():
        ai_service.ai_online = True
        ai_service.provider = MagicMock()
        ai_service.provider.check_connection = AsyncMock(return_value=True)

        class MockElement:
            def __init__(self, name):
                self.name = name
                self.description = ""
                self.stereotype = "Actor"
                self.threats = []

        actor = MockElement("Actor 1")
        threat_model = MagicMock()
        threat_model.actors = [{'object': actor}]
        threat_model.servers = []
        threat_model.dataflows = []
        threat_model.tm.description = "System desc"

        no_title = {"description": "Some threat with no title field", "category": "Spoofing"}
        ai_service.provider.generate_threats_batch = AsyncMock(
            return_value={"Actor 1": [no_title]}
        )

        with caplog.at_level("INFO"):
            await ai_service._enrich_with_ai_threats(threat_model)

        assert len(actor.threats) == 1
        assert actor.threats[0].description.startswith("(AI) Unknown AI Threat:")
        assert "None" not in caplog.text
        assert "Added AI threat 'Unknown AI Threat' to Actor 1" in caplog.text
    asyncio.run(_run())


def test_enrich_with_ai_threats_null_title_falls_back_consistently(ai_service, caplog):
    """The actually-observed real-world case: 'title' present but null (not absent) —
    dict.get('title', default) alone does NOT catch this, only 'or default' does.
    """
    async def _run():
        ai_service.ai_online = True
        ai_service.provider = MagicMock()
        ai_service.provider.check_connection = AsyncMock(return_value=True)

        class MockElement:
            def __init__(self, name):
                self.name = name
                self.description = ""
                self.stereotype = "Actor"
                self.threats = []

        actor = MockElement("Actor 1")
        threat_model = MagicMock()
        threat_model.actors = [{'object': actor}]
        threat_model.servers = []
        threat_model.dataflows = []
        threat_model.tm.description = "System desc"

        null_title = {"title": None, "description": "Some threat", "category": "Spoofing"}
        ai_service.provider.generate_threats_batch = AsyncMock(
            return_value={"Actor 1": [null_title]}
        )

        with caplog.at_level("INFO"):
            await ai_service._enrich_with_ai_threats(threat_model)

        assert len(actor.threats) == 1
        assert actor.threats[0].description.startswith("(AI) Unknown AI Threat:")
        assert "None" not in caplog.text
    asyncio.run(_run())


def test_enrich_with_ai_threats_confidence_threshold_filters_low_confidence(ai_service):
    """threat_generation.confidence_threshold was previously dead config — threats
    below the threshold must be dropped before being attached to the element.
    """
    async def _run():
        ai_service.ai_online = True
        ai_service.provider = MagicMock()
        ai_service.provider.check_connection = AsyncMock(return_value=True)
        ai_service.confidence_threshold = 0.7

        class MockElement:
            def __init__(self, name):
                self.name = name
                self.description = ""
                self.stereotype = "Actor"
                self.threats = []

        actor = MockElement("Actor 1")
        threat_model = MagicMock()
        threat_model.actors = [{'object': actor}]
        threat_model.servers = []
        threat_model.dataflows = [SimpleNamespace(name="Login", source=actor, sink=MockElement("Portal"), protocol="")]
        threat_model.tm.description = "System desc"

        # confidence is now GROUNDING-derived, not the LLM's number (docs/evaluation.md):
        # "Low" cites a CVE (a STRIDE threat is never CVE-grounded) -> flagged -> low
        # "High" targets real (absent) controls -> grounded -> high
        low_conf = {"title": "Low", "description": "RCE via CVE-2019-0708", "category": "Spoofing"}
        high_conf = {"title": "High", "description": "auth bypass with no WAF, no MFA, no IDS",
                     "category": "Spoofing", "capec_ids": ["CAPEC-115"],
                     "attack_ids": ["T1539"], "evidence": "Actor 1 sends Login to Portal"}
        ai_service.provider.generate_threats_batch = AsyncMock(
            return_value={"Actor 1": [low_conf, high_conf]}
        )

        await ai_service._enrich_with_ai_threats(threat_model)

        assert len(actor.threats) == 1
        assert "High" in actor.threats[0].description
    asyncio.run(_run())


def test_enrich_with_ai_threats_max_threats_per_component_caps_and_keeps_highest_confidence(ai_service):
    """threat_generation.max_threats_per_component was previously dead config — when
    set, only the top-N threats by confidence are kept per component.
    """
    async def _run():
        ai_service.ai_online = True
        ai_service.provider = MagicMock()
        ai_service.provider.check_connection = AsyncMock(return_value=True)
        ai_service.max_threats_per_component = 1

        class MockElement:
            def __init__(self, name):
                self.name = name
                self.description = ""
                self.stereotype = "Actor"
                self.threats = []

        actor = MockElement("Actor 1")
        threat_model = MagicMock()
        threat_model.actors = [{'object': actor}]
        threat_model.servers = []
        threat_model.dataflows = []
        threat_model.tm.description = "System desc"

        low = {"title": "Low", "description": "RCE via CVE-2019-0708", "category": "Spoofing"}
        high = {"title": "High", "description": "auth bypass with no WAF, no MFA, no IDS",
                "category": "Spoofing", "capec_ids": ["CAPEC-115"]}
        ai_service.provider.generate_threats_batch = AsyncMock(
            return_value={"Actor 1": [low, high]}
        )

        await ai_service._enrich_with_ai_threats(threat_model)

        assert len(actor.threats) == 1
        assert "High" in actor.threats[0].description
    asyncio.run(_run())

def test_load_ai_config_not_found(ai_service):
    with patch("os.path.exists", return_value=False):
        config = ai_service._load_ai_config("nonexistent.yaml")
        assert config == {}

def test_load_ai_config_parse_error(ai_service):
    with patch("os.path.exists", return_value=True):
        with patch("builtins.open", mock_open(read_data="{invalid: yaml")):
            config = ai_service._load_ai_config("bad.yaml")
            assert config == {}

def test_generate_rag_threats(ai_service):
    async def _run():
        ai_service.rag_generator = MagicMock()
        ai_service.rag_generator.generate_threats.return_value = [
            {"name": "RAG Threat", "description": "rag desc", "category": "Tampering", "likelihood": "high", "impact": "high"}
        ]

        threat_model = MagicMock()
        threat_model.tm.name = "Test TM"
        threat_model.tm.description = "Test desc"
        threat_model.actors = []
        threat_model.servers = []
        threat_model.dataflows = []

        threats = await ai_service._generate_rag_threats(threat_model)

        assert len(threats) == 1
        assert "RAG Threat" in threats[0].description
        assert threats[0].source == "LLM"
    asyncio.run(_run())

def test_generate_rag_threats_uses_top_k_examples_default(ai_service):
    """rag.top_k_examples was previously dead config — generate_threats() must be
    called with the configured k, defaulting to 5 when the key is absent.
    """
    async def _run():
        ai_service.rag_generator = MagicMock()
        ai_service.rag_generator.generate_threats.return_value = []

        threat_model = MagicMock()
        threat_model.tm.name = "Test TM"
        threat_model.tm.description = "Test desc"
        threat_model.actors = []
        threat_model.servers = []
        threat_model.dataflows = []

        await ai_service._generate_rag_threats(threat_model)

        call_kwargs = ai_service.rag_generator.generate_threats.call_args.kwargs
        assert call_kwargs["k"] == 5
    asyncio.run(_run())


def test_generate_rag_threats_uses_configured_top_k_examples(ai_service):
    async def _run():
        ai_service.ai_config["rag"]["top_k_examples"] = 8
        ai_service.rag_generator = MagicMock()
        ai_service.rag_generator.generate_threats.return_value = []

        threat_model = MagicMock()
        threat_model.tm.name = "Test TM"
        threat_model.tm.description = "Test desc"
        threat_model.actors = []
        threat_model.servers = []
        threat_model.dataflows = []

        await ai_service._generate_rag_threats(threat_model)

        call_kwargs = ai_service.rag_generator.generate_threats.call_args.kwargs
        assert call_kwargs["k"] == 8
    asyncio.run(_run())


def test_generate_rag_threats_skipped_below_min_components_threshold(ai_service):
    """rag.min_components — tiny models mostly restate single-component threats
    already covered by the per-component AI pass, so RAG's system-level pass is
    skipped when actors+servers (main model + sub-models) is below the threshold.
    """
    async def _run():
        ai_service.rag_min_components = 3
        ai_service.rag_generator = MagicMock()
        ai_service.rag_generator.generate_threats.return_value = [
            {"name": "RAG Threat", "description": "rag desc", "category": "Tampering"}
        ]

        threat_model = MagicMock()
        threat_model.tm.name = "Test TM"
        threat_model.tm.description = "Test desc"
        threat_model.actors = [MagicMock()]
        threat_model.servers = [MagicMock()]
        threat_model.dataflows = []
        threat_model.sub_models = []

        threats = await ai_service._generate_rag_threats(threat_model)

        assert threats == []
        ai_service.rag_generator.generate_threats.assert_not_called()
    asyncio.run(_run())


def test_generate_rag_threats_runs_at_or_above_min_components_threshold(ai_service):
    async def _run():
        ai_service.rag_min_components = 3
        ai_service.rag_generator = MagicMock()
        ai_service.rag_generator.generate_threats.return_value = [
            {"name": "RAG Threat", "description": "rag desc", "category": "Tampering"}
        ]

        threat_model = MagicMock()
        threat_model.tm.name = "Test TM"
        threat_model.tm.description = "Test desc"
        threat_model.actors = [MagicMock()]
        threat_model.servers = [MagicMock(), MagicMock()]
        threat_model.dataflows = []
        threat_model.sub_models = []

        threats = await ai_service._generate_rag_threats(threat_model)

        assert len(threats) == 1
        ai_service.rag_generator.generate_threats.assert_called_once()
    asyncio.run(_run())


def test_generate_rag_threats_counts_sub_model_components_toward_threshold(ai_service):
    """Cross-model RAG (project mode) sends main + sub-model markdown, so the
    threshold must count components across all of them, not just the main model.
    """
    async def _run():
        ai_service.rag_min_components = 3
        ai_service.rag_generator = MagicMock()
        ai_service.rag_generator.generate_threats.return_value = []

        sub_model = MagicMock()
        sub_model.tm.name = "Sub"
        sub_model.tm.description = "Sub desc"
        sub_model.actors = [MagicMock()]
        sub_model.servers = [MagicMock()]
        sub_model.dataflows = []

        threat_model = MagicMock()
        threat_model.tm.name = "Test TM"
        threat_model.tm.description = "Test desc"
        threat_model.actors = [MagicMock()]
        threat_model.servers = []
        threat_model.dataflows = []
        threat_model.sub_models = [sub_model]

        await ai_service._generate_rag_threats(threat_model)

        ai_service.rag_generator.generate_threats.assert_called_once()
    asyncio.run(_run())


def test_enrich_with_ai_threats_rag_enabled(ai_service):
    async def _run():
        ai_service.ai_online = True
        ai_service.provider = MagicMock()
        ai_service.provider.check_connection = AsyncMock(return_value=True)
        ai_service.rag_generator = MagicMock()
        ai_service.rag_generator.generate_threats.return_value = []

        # Mock threat model
        threat_model = MagicMock()
        threat_model.actors = []
        threat_model.servers = []
        threat_model.dataflows = []
        threat_model.tm.description = "System desc"
        threat_model.tm.global_threats_llm = []

        await ai_service._enrich_with_ai_threats(threat_model)

        ai_service.rag_generator.generate_threats.assert_called_once()
    asyncio.run(_run())


def test_enrich_with_ai_threats_rag_failure_does_not_abort_component_enrichment(ai_service):
    """A RAG-side exception (e.g. the prompts.yaml template bug this regression-tests)
    must not abort the whole enrichment — per-component threats must still be attached.
    Previously an unhandled exception from step 1 (RAG) propagated out of
    _enrich_with_ai_threats() entirely, so steps 2-5 (including per-component
    enrichment, the main value driver) never ran.
    """
    async def _run():
        ai_service.ai_online = True
        ai_service.provider = MagicMock()
        ai_service.provider.check_connection = AsyncMock(return_value=True)
        ai_service.rag_generator = MagicMock()
        ai_service.rag_generator.generate_threats.side_effect = KeyError('\n    "name"')

        class MockElement:
            def __init__(self, name):
                self.name = name
                self.description = ""
                self.stereotype = "Actor"
                self.threats = []

        actor = MockElement("Actor 1")
        threat_model = MagicMock()
        threat_model.actors = [{'object': actor}]
        threat_model.servers = []
        threat_model.dataflows = []
        threat_model.tm.description = "System desc"
        threat_model.tm.global_threats_llm = []

        threat_payload = {"title": "SQLi", "description": "SQL injection", "category": "Information Disclosure"}
        ai_service.provider.generate_threats_batch = AsyncMock(return_value={"Actor 1": [threat_payload]})

        await ai_service._enrich_with_ai_threats(threat_model)

        assert len(actor.threats) == 1
        assert "SQLi" in actor.threats[0].description
    asyncio.run(_run())

def test_enrich_with_ai_threats_json_fallback(ai_service):
    async def _run():
        ai_service.ai_online = True
        ai_service.provider = MagicMock()
        ai_service.provider.check_connection = AsyncMock(return_value=True)

        class MockElement:
            def __init__(self, name, description, stereotype):
                self.name = name
                self.description = description
                self.stereotype = stereotype
                self.threats = []

        actor = MockElement("Actor 1", "Actor desc", "Actor")
        threat_model = MagicMock()
        threat_model.actors = [{'object': actor}]
        threat_model.servers = []
        threat_model.dataflows = []
        threat_model.tm.description = "System desc"

        threat_payload = {"title": "Fenced", "description": "desc"}
        ai_service.provider.generate_threats_batch = AsyncMock(
            return_value={"Actor 1": [threat_payload]}
        )
        ai_service.provider.generate_threats = AsyncMock(return_value=[threat_payload])

        await ai_service._enrich_with_ai_threats(threat_model)
        assert len(actor.threats) == 1
        assert "Fenced" in actor.threats[0].description
    asyncio.run(_run())


# ---------------------------------------------------------------------------
# SOC analyst persona tests
# ---------------------------------------------------------------------------

def _make_ai_threat(title="SQL Injection", category="Information Disclosure", target_name="DB"):
    """Minimal ExtendedThreat-like object with source='AI'."""
    t = MagicMock()
    t.source = "AI"
    t.SID = title
    t.description = f"(AI) {title}: some description"
    t.category = category
    t.ai_details = {
        "title": title,
        "description": "Root cause detail",
        "attack_scenario": "1. Attacker sends payload\n2. DB executes query",
    }
    target = MagicMock()
    target.name = target_name
    t.target = target
    return t


def _make_soc_threat_model(actors=None, servers=None, dataflows=None):
    """Minimal threat_model mock for SOC tests."""
    tm = MagicMock()
    tm.actors = actors if actors is not None else [{"name": "User", "object": MagicMock()}]
    tm.servers = servers if servers is not None else [{"name": "WebApp", "object": MagicMock()}]
    # boundaries as dict
    b_info = MagicMock()
    b_info.get = lambda k, d=None: {"isTrusted": False}.get(k, d)
    tm.boundaries = {"Internet": {"isTrusted": False}}
    df = MagicMock()
    df.source.name = "User"
    df.sink.name = "WebApp"
    df.protocol = "HTTPS"
    df.is_encrypted = True
    df.is_authenticated = True
    tm.dataflows = dataflows if dataflows is not None else [df]
    return tm


class TestCompressModelForSoc:
    def test_boundaries_and_flows(self):
        tm = _make_soc_threat_model()
        digest_str = AIService._compress_model_for_soc(tm)
        digest = json.loads(digest_str)
        assert any(b["name"] == "Internet" for b in digest["boundaries"])
        assert any("WebApp" in f for f in digest["flows"])

    def test_empty_model(self):
        tm = _make_soc_threat_model(actors=[], servers=[], dataflows=[])
        digest_str = AIService._compress_model_for_soc(tm)
        digest = json.loads(digest_str)
        assert digest["boundaries"] is not None
        assert digest["flows"] == []
        assert digest["components"] == []

    def test_actor_name_from_dict_with_name_key(self):
        tm = _make_soc_threat_model(actors=[{"name": "UserX", "object": MagicMock()}])
        digest_str = AIService._compress_model_for_soc(tm)
        digest = json.loads(digest_str)
        assert any(c["name"] == "UserX" for c in digest["components"])

    def test_actor_name_from_dict_with_object_key_only(self):
        obj = MagicMock()
        obj.name = "DerivedName"
        tm = _make_soc_threat_model(actors=[{"object": obj}])
        digest_str = AIService._compress_model_for_soc(tm)
        digest = json.loads(digest_str)
        assert any(c["name"] == "DerivedName" for c in digest["components"])

    def test_flow_caps_at_20(self):
        dfs = []
        for i in range(25):
            df = MagicMock()
            df.source.name = f"Src{i}"
            df.sink.name = f"Dst{i}"
            df.protocol = "HTTP"
            df.is_encrypted = False
            df.is_authenticated = False
            dfs.append(df)
        tm = _make_soc_threat_model(dataflows=dfs)
        digest = json.loads(AIService._compress_model_for_soc(tm))
        assert len(digest["flows"]) == 20

    def test_encrypted_flag_in_flow(self):
        df = MagicMock()
        df.source.name = "A"
        df.sink.name = "B"
        df.protocol = "SQL"
        df.is_encrypted = True
        df.is_authenticated = False
        tm = _make_soc_threat_model(dataflows=[df])
        digest = json.loads(AIService._compress_model_for_soc(tm))
        assert "+enc" in digest["flows"][0]

    def test_auth_flag_in_flow(self):
        df = MagicMock()
        df.source.name = "A"
        df.sink.name = "B"
        df.protocol = "SQL"
        df.is_encrypted = False
        df.is_authenticated = True
        tm = _make_soc_threat_model(dataflows=[df])
        digest = json.loads(AIService._compress_model_for_soc(tm))
        assert "+auth" in digest["flows"][0]


@pytest.fixture
def soc_ai_service():
    with patch("os.path.exists", return_value=True):
        with patch("builtins.open", mock_open(read_data="ai_providers: {}\n")):
            svc = AIService(config_path="dummy.yaml")
    svc.ai_online = True
    svc._ai_semaphore = asyncio.Semaphore(1)
    return svc


class TestEnrichWithSocAnalysis:
    def test_skips_when_offline(self, soc_ai_service):
        soc_ai_service.ai_online = False
        soc_ai_service.provider = MagicMock()
        tm = _make_soc_threat_model()
        asyncio.run(soc_ai_service._enrich_with_soc_analysis(tm))
        soc_ai_service.provider.generate_soc_analysis.assert_not_called()

    def test_skips_when_no_ai_threats(self, soc_ai_service):
        soc_ai_service.provider = MagicMock()
        soc_ai_service.provider.generate_soc_analysis = AsyncMock(return_value=[])
        tm = _make_soc_threat_model()
        # actors/servers have no threats
        obj = MagicMock()
        obj.threats = []
        tm.actors = [{"name": "U", "object": obj}]
        tm.servers = []
        tm.dataflows = []
        # boundaries with no boundary object
        tm.boundaries = {"B": {"isTrusted": True}}
        asyncio.run(soc_ai_service._enrich_with_soc_analysis(tm))
        soc_ai_service.provider.generate_soc_analysis.assert_not_called()

    def test_soc_analysis_stored_on_threat(self, soc_ai_service):
        async def _run():
            threat = _make_ai_threat("SQLi")
            obj = MagicMock()
            obj.threats = [threat]
            tm = _make_soc_threat_model(actors=[{"name": "U", "object": obj}])
            tm.servers = []
            tm.dataflows = []
            tm.boundaries = {"B": {"isTrusted": True, "boundary": None}}

            soc_result = [{
                "threat_id": "t-0",
                "detectability": "medium",
                "missing_logs": ["Sysmon Event 1"],
                "siem_rules": [{"title": "Rule", "logic": "EventID=1"}],
                "iocs": ["evil.exe"],
            }]
            soc_ai_service.provider = MagicMock()
            soc_ai_service.provider.generate_soc_analysis = AsyncMock(return_value=soc_result)

            await soc_ai_service._enrich_with_soc_analysis(tm)

            assert threat.ai_details["soc_analysis"]["detectability"] == "medium"
            assert threat.ai_details["soc_analysis"]["missing_logs"] == ["Sysmon Event 1"]
            assert threat.ai_details["soc_analysis"]["iocs"] == ["evil.exe"]
        asyncio.run(_run())

    def test_non_ai_threats_are_ignored(self, soc_ai_service):
        async def _run():
            pytm_threat = MagicMock()
            pytm_threat.source = "pytm"
            obj = MagicMock()
            obj.threats = [pytm_threat]
            tm = _make_soc_threat_model(actors=[{"name": "U", "object": obj}])
            tm.servers = []
            tm.dataflows = []
            tm.boundaries = {}

            soc_ai_service.provider = MagicMock()
            soc_ai_service.provider.generate_soc_analysis = AsyncMock(return_value=[])

            await soc_ai_service._enrich_with_soc_analysis(tm)
            # No SOC call because no AI threats
            soc_ai_service.provider.generate_soc_analysis.assert_not_called()
        asyncio.run(_run())

    def test_provider_error_is_silenced(self, soc_ai_service):
        async def _run():
            threat = _make_ai_threat("T1")
            obj = MagicMock()
            obj.threats = [threat]
            tm = _make_soc_threat_model(actors=[{"name": "U", "object": obj}])
            tm.servers = []
            tm.dataflows = []
            tm.boundaries = {}

            soc_ai_service.provider = MagicMock()
            soc_ai_service.provider.generate_soc_analysis = AsyncMock(
                side_effect=RuntimeError("LLM timeout")
            )

            # Must not raise
            await soc_ai_service._enrich_with_soc_analysis(tm)
            # Threat should not have soc_analysis
            assert "soc_analysis" not in (threat.ai_details or {})
        asyncio.run(_run())

    def test_bad_provider_response_type_is_silenced(self, soc_ai_service):
        async def _run():
            threat = _make_ai_threat("T1")
            obj = MagicMock()
            obj.threats = [threat]
            tm = _make_soc_threat_model(actors=[{"name": "U", "object": obj}])
            tm.servers = []
            tm.dataflows = []
            tm.boundaries = {}

            soc_ai_service.provider = MagicMock()
            soc_ai_service.provider.generate_soc_analysis = AsyncMock(
                return_value={"unexpected": "dict"}  # not a list
            )

            await soc_ai_service._enrich_with_soc_analysis(tm)
            assert "soc_analysis" not in (threat.ai_details or {})
        asyncio.run(_run())

    def test_batching_splits_threats(self, soc_ai_service):
        async def _run():
            threats = [_make_ai_threat(f"T{i}") for i in range(10)]
            obj = MagicMock()
            obj.threats = threats
            tm = _make_soc_threat_model(actors=[{"name": "U", "object": obj}])
            tm.servers = []
            tm.dataflows = []
            tm.boundaries = {}

            calls = []
            async def _mock_soc(batch_prompt, system_prompt):
                parsed = json.loads(batch_prompt.split("## Threats to Analyze\n")[1].split("\n---")[0])
                calls.append(len(parsed))
                return [{"threat_id": t["id"], "detectability": "low", "missing_logs": [], "siem_rules": [], "iocs": []} for t in parsed]

            soc_ai_service.provider = MagicMock()
            soc_ai_service.provider.generate_soc_analysis = _mock_soc
            await soc_ai_service._enrich_with_soc_analysis(tm, batch_size=4)
            assert len(calls) == 3  # 10 threats / 4 per batch → 3 batches
            assert sum(calls) == 10
        asyncio.run(_run())


def _enrich_servers(ai_service, names, batch_result):
    class Element:
        description, stereotype = "", "Server"

        def __init__(self, name):
            self.name, self.threats = name, []

    elements = [Element(n) for n in names]
    tm = MagicMock()
    tm.actors, tm.dataflows, tm.boundaries = [], [], {}
    tm.servers = [{"object": e, "name": e.name, "type": "database"} for e in elements]
    tm.tm.description = ""
    ai_service.ai_online, ai_service.confidence_threshold, ai_service.rate_limit_sleep = True, 0, 0
    ai_service.provider = MagicMock()
    ai_service.provider.generate_threats_batch = AsyncMock(return_value=batch_result)
    ai_service.provider.generate_threats = AsyncMock(return_value=[])
    asyncio.run(ai_service._enrich_with_ai_threats(tm))
    return elements


def test_empty_threat_list_is_an_answer_not_a_failure(ai_service):
    _enrich_servers(ai_service, ["Orders DB"], {"Orders DB": []})
    ai_service.provider.generate_threats.assert_not_awaited()


def test_ai_threats_that_repeat_a_rule_or_each_other_are_dropped(ai_service):
    names = ["DB 1", "DB 2", "DB 3"]
    known = {"title": "Data theft", "category": "Information Disclosure", "attack_ids": ["T1213"]}
    new = {"title": "Account reuse", "category": "Spoofing", "attack_ids": ["T1078"]}
    elements = _enrich_servers(ai_service, names, {n: [dict(known), dict(new)] for n in names})
    assert [[t.ai_details["title"] for t in e.threats] for e in elements] == [["Account reuse"], ["Account reuse"], []]


def test_system_scope_attaches_reviewed_threats(ai_service):
    """ai_scope: system — a few calls for the whole model, no per-component generation."""
    from threat_analysis.core.models_module import ThreatModel

    model = ThreatModel("Game", "A game")
    model.add_boundary("Cloud", isTrusted=True)
    model.add_server("Scores", boundary_name="Cloud")
    ai_service.ai_config["threat_generation"] = {"ai_scope": "system"}
    ai_service.ai_online = True
    ai_service.provider = MagicMock()
    ai_service.provider.generate_threats_batch = AsyncMock()
    ai_service._enrich_with_soc_analysis = AsyncMock()
    ai_service.provider.generate_json = AsyncMock(side_effect=[
        {"threats": [{"component": "Scores", "category": "Tampering", "title": "Forged score", "description": "d"}]},
        {"verdicts": [{"n": 0, "covered": False, "useful": 3, "attack_ids": []}]},
        {"threats": []},  # the wider round finds nothing more
    ])

    asyncio.run(ai_service._enrich_with_ai_threats(model))

    threats = [t for t in model.servers[0]["object"].threats if getattr(t, "source", "") == "AI"]
    assert [t.ai_details["title"] for t in threats] == ["Forged score"]
    assert threats[0].attack_ids_reviewed is True
    ai_service.provider.generate_threats_batch.assert_not_awaited()


@pytest.mark.parametrize("with_review,expected_calls", [(None, 1), (True, 1), (False, 0)])
def test_system_scope_runs_rag_unless_switched_off(ai_service, with_review, expected_calls):
    """ai_scope: system used to skip the RAG pass, so a built store was never queried."""
    model = MagicMock()
    ai_service.ai_config["threat_generation"] = {"ai_scope": "system"}
    rag = ai_service.ai_config.setdefault("rag", {})
    rag.pop("with_system_review", None)
    if with_review is not None:
        rag["with_system_review"] = with_review
    ai_service.ai_online = True
    ai_service.rag_generator = MagicMock()
    ai_service._generate_rag_threats = AsyncMock(return_value=[])
    ai_service._load_context = MagicMock(side_effect=RuntimeError("stop after the RAG step"))

    with pytest.raises(RuntimeError, match="stop after the RAG step"):
        asyncio.run(ai_service._enrich_with_ai_threats(model))
    assert ai_service._generate_rag_threats.await_count == expected_calls
