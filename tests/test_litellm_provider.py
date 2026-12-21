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

import pytest
from unittest.mock import MagicMock, patch, AsyncMock, mock_open
import asyncio
import os
import sys
from pathlib import Path

# Mock litellm
sys.modules['litellm'] = MagicMock()

from threat_analysis.ai_engine.providers.litellm_client import LiteLLMClient
from threat_analysis.ai_engine.providers.litellm_provider import LiteLLMProvider

# --- LiteLLMClient Tests ---

def test_litellm_client_load_config_success():
    mock_config_yaml = """
ai_providers:
  openai:
    enabled: true
    model: "gpt-4"
    api_key_env: "OPENAI_API_KEY"
    api_base: "http://proxy.internal"
"""
    async def _run():
        with patch("builtins.open", mock_open(read_data=mock_config_yaml)), \
             patch("threat_analysis.ai_engine.providers.litellm_client.PROJECT_ROOT", Path("/tmp")), \
             patch("importlib.import_module"), \
             patch.object(LiteLLMClient, "check_connection", return_value=True), \
             patch("os.getenv", return_value="sk-test"):

            client = LiteLLMClient()
            await client._load_ai_config()

            assert client.model_name == "openai/gpt-4"
            assert client.api_base == "http://proxy.internal"
            assert client.ai_online is True
    asyncio.run(_run())

def test_litellm_client_check_connection_fail():
    async def _run():
        client = LiteLLMClient()
        client.model_name = "test"
        client._litellm_module = MagicMock()
        client._litellm_module.acompletion = AsyncMock(side_effect=Exception("Failed"))

        result = await client.check_connection()
        assert result is False
    asyncio.run(_run())

def test_litellm_client_generate_content_no_ai():
    async def _run():
        client = LiteLLMClient()
        client.ai_online = False
        with pytest.raises(RuntimeError, match="AI server is not available"):
            async for chunk in client.generate_content("p", "s"):
                pass
    asyncio.run(_run())

def test_litellm_client_generate_content_success():
    async def _run():
        client = LiteLLMClient()
        client.ai_online = True
        client.model_name = "openai/test"
        client._litellm_module = MagicMock()

        mock_response = MagicMock()
        mock_response.choices[0].message.content = "AI Response"
        client._litellm_module.acompletion = AsyncMock(return_value=mock_response)

        responses = []
        async for chunk in client.generate_content("p", "s", stream=False):
            responses.append(chunk)

        assert responses == ["AI Response"]
    asyncio.run(_run())

def test_litellm_client_generate_content_json():
    async def _run():
        client = LiteLLMClient()
        client.ai_online = True
        client.model_name = "openai/test"
        client._litellm_module = MagicMock()

        mock_response = MagicMock()
        mock_response.choices[0].message.content = '```json\n{"result": "ok"}\n```'
        client._litellm_module.acompletion = AsyncMock(return_value=mock_response)

        responses = []
        with patch("threat_analysis.ai_engine.providers.litellm_client.extract_json_from_llm_response", return_value='{"result": "ok"}'):
            async for chunk in client.generate_content("p", "s", stream=False, output_format="json"):
                responses.append(chunk)

        assert responses == [{"result": "ok"}]
    asyncio.run(_run())

def test_litellm_client_ollama_config():
    mock_config_yaml = """
ai_providers:
  ollama:
    enabled: true
    model: "llama3"
    host: "http://ollama:11434"
"""
    async def _run():
        with patch("builtins.open", mock_open(read_data=mock_config_yaml)), \
             patch("threat_analysis.ai_engine.providers.litellm_client.PROJECT_ROOT", Path("/tmp")), \
             patch("importlib.import_module"), \
             patch.object(LiteLLMClient, "check_connection", return_value=True):

            client = LiteLLMClient()
            await client._load_ai_config()
            assert client.model_name == "ollama/llama3"
            assert os.environ.get("OLLAMA_API_BASE") == "http://ollama:11434"
    asyncio.run(_run())

def test_litellm_client_gemini_api_key():
    mock_config_yaml = """
ai_providers:
  gemini:
    enabled: true
    model: "flash"
    api_key_env: "GEMINI_API_KEY"
"""
    # Set env vars directly before asyncio.run() — patch.dict inside async context
    # is unreliable in Python 3.14 where asyncio.run() may isolate the environment.
    saved_gemini = os.environ.pop("GEMINI_API_KEY", None)
    saved_google = os.environ.pop("GOOGLE_API_KEY", None)
    os.environ["GEMINI_API_KEY"] = "gemini-key"
    try:
        async def _run():
            with patch("builtins.open", mock_open(read_data=mock_config_yaml)), \
                 patch("threat_analysis.ai_engine.providers.litellm_client.PROJECT_ROOT", Path("/tmp")), \
                 patch("importlib.import_module"), \
                 patch.object(LiteLLMClient, "check_connection", return_value=True):

                client = LiteLLMClient()
                await client._load_ai_config()
                assert os.environ.get("GEMINI_API_KEY") == "gemini-key"
                assert os.environ.get("GOOGLE_API_KEY") == "gemini-key"
        asyncio.run(_run())
    finally:
        os.environ.pop("GEMINI_API_KEY", None)
        os.environ.pop("GOOGLE_API_KEY", None)
        if saved_gemini is not None:
            os.environ["GEMINI_API_KEY"] = saved_gemini
        if saved_google is not None:
            os.environ["GOOGLE_API_KEY"] = saved_google

def test_litellm_client_no_provider():
    mock_config_yaml = "ai_providers: {}"
    async def _run():
        with patch("builtins.open", mock_open(read_data=mock_config_yaml)), \
             patch("threat_analysis.ai_engine.providers.litellm_client.PROJECT_ROOT", Path("/tmp")):
            client = LiteLLMClient()
            await client._load_ai_config()
            assert client.provider_config == {}
    asyncio.run(_run())

def test_litellm_client_file_not_found():
    async def _run():
        with patch("builtins.open", side_effect=FileNotFoundError()), \
             patch("threat_analysis.ai_engine.providers.litellm_client.PROJECT_ROOT", Path("/tmp")):
            client = LiteLLMClient()
            await client._load_ai_config()
            assert client.ai_config == {}
    asyncio.run(_run())

# --- enable_thinking config tests ---

def test_enable_thinking_omitted_when_not_configured():
    """enable_thinking must be absent from the request when not set in provider config.

    Some providers (e.g. Anthropic) reject unknown parameters outright, so the key
    must only be sent when a provider block explicitly opts in.
    """
    async def _run():
        client = LiteLLMClient()
        client.ai_online = True
        client.model_name = "openai/test"
        client.provider_config = {}
        client.ai_config = {}
        client.stream = False
        client._litellm_module = MagicMock()

        mock_response = MagicMock()
        mock_response.choices[0].message.content = "ok"
        client._litellm_module.acompletion = AsyncMock(return_value=mock_response)

        async for _ in client.generate_content("p", "s", stream=False):
            pass

        call_kwargs = client._litellm_module.acompletion.call_args[1]
        assert "enable_thinking" not in call_kwargs
    asyncio.run(_run())


def test_enable_thinking_true_from_provider_config():
    """enable_thinking=True is forwarded to acompletion when set in provider config."""
    async def _run():
        client = LiteLLMClient()
        client.ai_online = True
        client.model_name = "anthropic/claude-3-5-sonnet"
        client.provider_config = {"enable_thinking": True, "max_tokens": 8192, "temperature": 0.7}
        client.ai_config = {}
        client.stream = False
        client._litellm_module = MagicMock()

        mock_response = MagicMock()
        mock_response.choices[0].message.content = "ok"
        client._litellm_module.acompletion = AsyncMock(return_value=mock_response)

        async for _ in client.generate_content("p", "s", stream=False):
            pass

        call_kwargs = client._litellm_module.acompletion.call_args[1]
        assert call_kwargs["enable_thinking"] is True
    asyncio.run(_run())


def test_check_connection_does_not_pass_enable_thinking():
    """check_connection health ping must not pass enable_thinking (max_tokens=1, param is useless there)."""
    async def _run():
        client = LiteLLMClient()
        client.model_name = "openai/test"
        client.provider_config = {"enable_thinking": True}
        client._litellm_module = MagicMock()
        client._litellm_module.acompletion = AsyncMock(return_value=MagicMock())

        await client.check_connection()

        call_kwargs = client._litellm_module.acompletion.call_args[1]
        assert "enable_thinking" not in call_kwargs
    asyncio.run(_run())


# --- LiteLLMProvider Tests ---

def test_litellm_provider_check_connection():
    async def _run():
        with patch("threat_analysis.ai_engine.providers.litellm_client.LiteLLMClient.create", new_callable=AsyncMock) as mock_create:
            mock_client = MagicMock()
            mock_client.check_connection = AsyncMock(return_value=True)
            mock_create.return_value = mock_client

            provider = LiteLLMProvider({})
            result = await provider.check_connection()
            assert result is True
    asyncio.run(_run())

def test_litellm_provider_generate_threats():
    async def _run():
        with patch("threat_analysis.ai_engine.providers.litellm_client.LiteLLMClient.create", new_callable=AsyncMock) as mock_create:
            mock_client = MagicMock()
            async def mock_gen(**kwargs):
                yield {"threats": [{"id": "T1"}]}
            mock_client.generate_content = mock_gen
            mock_create.return_value = mock_client

            provider = LiteLLMProvider({})
            result = await provider.generate_threats({}, {})
            assert result == [{"id": "T1"}]
    asyncio.run(_run())

def test_litellm_provider_generate_debate_turn():
    async def _run():
        with patch("threat_analysis.ai_engine.providers.litellm_client.LiteLLMClient.create", new_callable=AsyncMock) as mock_create:
            mock_client = MagicMock()
            async def mock_gen(**kwargs):
                yield {"viability_score": 0.6, "techniques_attempted": ["T1190"]}
            mock_client.generate_content = mock_gen
            mock_create.return_value = mock_client

            provider = LiteLLMProvider({})
            result = await provider.generate_debate_turn("prompt", "system")
            assert result == {"viability_score": 0.6, "techniques_attempted": ["T1190"]}
    asyncio.run(_run())

def test_litellm_provider_generate_soc_analysis_success():
    async def _run():
        with patch("threat_analysis.ai_engine.providers.litellm_client.LiteLLMClient.create", new_callable=AsyncMock) as mock_create:
            mock_client = MagicMock()
            async def mock_gen(**kwargs):
                yield [{"threat_id": "t-0", "detectability": "medium"}]
            mock_client.generate_content = mock_gen
            mock_create.return_value = mock_client

            provider = LiteLLMProvider({})
            result = await provider.generate_soc_analysis("prompt", "system")
            assert result == [{"threat_id": "t-0", "detectability": "medium"}]
    asyncio.run(_run())

def test_litellm_provider_generate_soc_analysis_logs_error_string(caplog):
    """A JSON-parsing failure (truncated response, etc.) must be logged, not silently
    swallowed into an empty list indistinguishable from 'nothing to analyze'.
    """
    async def _run():
        with patch("threat_analysis.ai_engine.providers.litellm_client.LiteLLMClient.create", new_callable=AsyncMock) as mock_create:
            mock_client = MagicMock()
            async def mock_gen(**kwargs):
                yield "Error: No valid JSON found in AI response (finish_reason=length)."
            mock_client.generate_content = mock_gen
            mock_create.return_value = mock_client

            provider = LiteLLMProvider({})
            with caplog.at_level("WARNING"):
                result = await provider.generate_soc_analysis("prompt", "system")
            assert result == []
            assert "generate_soc_analysis" in caplog.text
            assert "No valid JSON found" in caplog.text
    asyncio.run(_run())


def test_force_provider_selects_disabled_provider():
    """SECOPSTM_FORCE_PROVIDER can select a provider with enabled: false."""
    mock_config_yaml = """
ai_providers:
  openai:
    enabled: true
    model: "gpt-4"
    api_key_env: "OPENAI_API_KEY"
  xai:
    enabled: false
    model: "grok-3-latest"
    api_key_env: "XAI_API_KEY"
    api_base: "https://api.x.ai/v1"
"""
    async def _run():
        with patch("builtins.open", mock_open(read_data=mock_config_yaml)), \
             patch("threat_analysis.ai_engine.providers.litellm_client.PROJECT_ROOT", Path("/tmp")), \
             patch("importlib.import_module"), \
             patch.object(LiteLLMClient, "check_connection", return_value=True), \
             patch.dict(os.environ, {"SECOPSTM_FORCE_PROVIDER": "xai"}), \
             patch("os.getenv", return_value="xai-test"):
            client = LiteLLMClient()
            await client._load_ai_config()
            assert client.model_name == "xai/grok-3-latest"
            assert client.api_base == "https://api.x.ai/v1"

    asyncio.run(_run())


def test_force_provider_unset_keeps_first_enabled():
    """When SECOPSTM_FORCE_PROVIDER is unset, first enabled: true wins."""
    mock_config_yaml = """
ai_providers:
  openai:
    enabled: true
    model: "gpt-4"
    api_key_env: "OPENAI_API_KEY"
  xai:
    enabled: false
    model: "grok-3-latest"
    api_key_env: "XAI_API_KEY"
"""
    async def _run():
        env_without = {k: v for k, v in os.environ.items() if k != "SECOPSTM_FORCE_PROVIDER"}
        with patch("builtins.open", mock_open(read_data=mock_config_yaml)), \
             patch("threat_analysis.ai_engine.providers.litellm_client.PROJECT_ROOT", Path("/tmp")), \
             patch("importlib.import_module"), \
             patch.object(LiteLLMClient, "check_connection", return_value=True), \
             patch.dict(os.environ, env_without, clear=True), \
             patch("os.getenv", return_value="sk-test"):
            client = LiteLLMClient()
            await client._load_ai_config()
            assert client.model_name == "openai/gpt-4"

    asyncio.run(_run())


def test_force_provider_unknown_name_falls_back_to_enabled_scan():
    """When SECOPSTM_FORCE_PROVIDER names a non-existent provider, fall back to enabled scan."""
    mock_config_yaml = """
ai_providers:
  openai:
    enabled: true
    model: "gpt-4"
    api_key_env: "OPENAI_API_KEY"
"""
    async def _run():
        with patch("builtins.open", mock_open(read_data=mock_config_yaml)), \
             patch("threat_analysis.ai_engine.providers.litellm_client.PROJECT_ROOT", Path("/tmp")), \
             patch("importlib.import_module"), \
             patch.object(LiteLLMClient, "check_connection", return_value=True), \
             patch.dict(os.environ, {"SECOPSTM_FORCE_PROVIDER": "nonexistent"}), \
             patch("os.getenv", return_value="sk-test"):
            client = LiteLLMClient()
            await client._load_ai_config()
            assert client.model_name == "openai/gpt-4"

    asyncio.run(_run())


def test_force_provider_null_body_falls_back_to_enabled_scan():
    """A forced provider whose config body is null/empty (everything commented
    out) must fall through to the enabled scan, not select a provider-less config."""
    mock_config_yaml = """
ai_providers:
  openai:
    enabled: true
    model: "gpt-4"
    api_key_env: "OPENAI_API_KEY"
  groq:
"""
    async def _run():
        with patch("builtins.open", mock_open(read_data=mock_config_yaml)), \
             patch("threat_analysis.ai_engine.providers.litellm_client.PROJECT_ROOT", Path("/tmp")), \
             patch("importlib.import_module"), \
             patch.object(LiteLLMClient, "check_connection", return_value=True), \
             patch.dict(os.environ, {"SECOPSTM_FORCE_PROVIDER": "groq"}), \
             patch("os.getenv", return_value="sk-test"):
            client = LiteLLMClient()
            await client._load_ai_config()
            assert client.model_name == "openai/gpt-4"

    asyncio.run(_run())


def test_enabled_scan_skips_null_body_provider_ordered_before_enabled_one():
    """A null-bodied provider block (e.g. everything commented out) ordered
    before an enabled provider in ai_providers must not raise AttributeError
    on `.get('enabled')` — it must be skipped and the scan must continue to
    the next, enabled provider."""
    mock_config_yaml = """
ai_providers:
  groq:
  openai:
    enabled: true
    model: "gpt-4"
    api_key_env: "OPENAI_API_KEY"
"""
    async def _run():
        with patch("builtins.open", mock_open(read_data=mock_config_yaml)), \
             patch("threat_analysis.ai_engine.providers.litellm_client.PROJECT_ROOT", Path("/tmp")), \
             patch("importlib.import_module"), \
             patch.object(LiteLLMClient, "check_connection", return_value=True), \
             patch("os.getenv", return_value="sk-test"):
            client = LiteLLMClient()
            await client._load_ai_config()
            assert client.model_name == "openai/gpt-4"

    asyncio.run(_run())


@pytest.mark.parametrize("content, error", [
    ("", "no content"),
    ("no json at all", "No valid JSON"),
    (RuntimeError("upstream 503"), "RuntimeError: upstream 503"),
])
def test_a_failed_call_logs_its_model_and_cause(caplog, content, error):
    """The "AI run:" line only counts failed calls: the log must say which one failed and why."""
    async def _run():
        client = LiteLLMClient()
        client.ai_online = True
        client.model_name = "openai/test"
        client.provider_config = {}
        client.ai_config = {}
        client._litellm_module = MagicMock()
        if isinstance(content, Exception):
            client._litellm_module.acompletion = AsyncMock(side_effect=content)
        else:
            response = MagicMock()
            response.choices[0].message.content = content
            response.choices[0].finish_reason = "stop"
            client._litellm_module.acompletion = AsyncMock(return_value=response)
        with patch("threat_analysis.ai_engine.providers.litellm_client.extract_json_from_llm_response",
                   return_value=None):
            return [c async for c in client.generate_content("p", "s", stream=False, output_format="json",
                                                             model="openai/review")]

    with caplog.at_level("WARNING"):
        chunks = asyncio.run(_run())
    assert len(chunks) == 1 and chunks[0].startswith("Error:") and error in chunks[0]
    assert any("openai/review" in r.getMessage() and error in r.getMessage() for r in caplog.records)
